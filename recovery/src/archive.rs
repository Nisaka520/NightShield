use crate::{
    BLOCK,
    Error::{self, Auth, Format, Resource},
    Header, Key, Progress, ProgressFn, Result, Unlocked, bytes, eof,
    paths::{Index, Record},
    platform::{Destination, Transaction},
};
use std::{fs::File, io::Read};
use zeroize::{Zeroize, Zeroizing};

struct Stream<'a, 'p> {
    file: &'a mut File,
    h: &'a Header,
    key: &'a Key,
    tags: &'a mut [u8],
    second: bool,
    frame: u64,
    consumed: u64,
    at: usize,
    end: usize,
    buf: Zeroizing<Vec<u8>>,
    progress: &'a mut ProgressFn<'p>,
}
impl Stream<'_, '_> {
    fn more(&mut self) -> Result<()> {
        let i = self.frame;
        if i >= self.h.frames {
            return Err(Format);
        }
        let n = (self.h.len - i * BLOCK as u64).min(BLOCK as u64) as usize;
        let mut aad = [0u8; 96];
        aad[..80].copy_from_slice(&self.h.raw);
        self.file.read_exact(&mut aad[80..])?;
        let mut expected = [0; 16];
        expected[..8].copy_from_slice(&i.to_le_bytes());
        expected[8..12].copy_from_slice(&(n as u32).to_le_bytes());
        expected[12] = u8::from(i + 1 == self.h.frames);
        if aad[80..] != expected {
            return Err(Auth);
        }
        let data = &mut self.buf[..n];
        self.file.read_exact(data)?;
        let mut tag = [0; 16];
        self.file.read_exact(&mut tag)?;
        let start = i as usize * 16;
        let saved = &mut self.tags[start..start + 16];
        if self.second && saved != tag {
            return Err(Auth);
        }
        self.key.open(data, &tag, &aad, &self.h.nonce(i)?)?;
        if !self.second {
            saved.copy_from_slice(&tag)
        }
        self.at = 0;
        self.end = n;
        self.frame += 1;
        (self.progress)(Progress {
            pass: if self.second { 2 } else { 1 },
            done: self.consumed,
            total: self.h.len,
        })
    }
    fn consume(&mut self, mut n: u64, mut sink: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if n > self.h.len - self.consumed {
            return Err(Format);
        }
        while n != 0 {
            if self.at == self.end {
                self.more()?
            }
            let take = n.min((self.end - self.at) as u64) as usize;
            let data = &mut self.buf[self.at..self.at + take];
            let written = sink(data);
            data.zeroize();
            written?;
            n -= take as u64;
            self.at += take;
            self.consumed += take as u64;
        }
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut at = 0;
        self.consume(buf.len() as u64, |chunk| {
            buf[at..at + chunk.len()].copy_from_slice(chunk);
            at += chunk.len();
            Ok(())
        })
    }
    fn walk(
        &mut self,
        mut output: Option<(&[Record], &mut Transaction)>,
    ) -> Result<Option<Vec<Record>>> {
        let mut fixed = Zeroizing::new([0; 12]);
        self.read(&mut fixed[..])?;
        let root = fixed[4];
        let count = u32::from_le_bytes(fixed[8..].try_into().unwrap()) as usize;
        if &fixed[..4] != b"PKG1"
            || !matches!(root, 1 | 2)
            || fixed[5..8] != [0; 3]
            || !(1..=100000).contains(&count)
            || (root == 1 && count != 1)
            || (count as u64) * 13 > self.h.len - 12
            || output.as_ref().is_some_and(|(r, _)| r.len() != count)
        {
            return Err(Format);
        }
        let mut index = if self.second {
            None
        } else {
            Some(Index::new(count)?)
        };
        let mut path_buf = Zeroizing::new([0; 4096]);
        for i in 0..count {
            self.read(&mut fixed[..])?;
            let kind = fixed[0];
            let dir = kind == 2;
            let n = u16::from_le_bytes(fixed[2..4].try_into().unwrap()) as usize;
            let size = u64::from_le_bytes(fixed[4..].try_into().unwrap());
            let reserved = n as u64 + (count - i - 1) as u64 * 13;
            if !matches!(kind, 1 | 2)
                || fixed[1] != 0
                || (i == 0 && kind != root)
                || (dir && size != 0)
                || !(1..=4096).contains(&n)
                || self.h.len - self.consumed < reserved
                || size > self.h.len - self.consumed - reserved
            {
                return Err(Format);
            }
            self.read(&mut path_buf[..n])?;
            let path = std::str::from_utf8(&path_buf[..n]).map_err(|_| Error::Path)?;
            match (&mut index, &mut output) {
                (Some(index), None) => {
                    index.add(path, dir, size)?;
                    self.consume(size, |_| Ok(()))?;
                }
                (None, Some((records, transaction))) => {
                    let record = &records[i];
                    if record.path.as_str() != path || record.dir != dir || record.size != size {
                        return Err(Auth);
                    }
                    transaction.create(record)?;
                    self.consume(size, |data| transaction.write(data))?;
                    transaction.finish_record(record)?;
                }
                _ => return Err(Format),
            }
            path_buf[..n].zeroize();
            if i % 256 == 255 {
                (self.progress)(Progress {
                    pass: if self.second { 2 } else { 1 },
                    done: self.consumed,
                    total: self.h.len,
                })?;
            }
        }
        if self.consumed != self.h.len || self.frame != self.h.frames || self.at != self.end {
            return Err(Format);
        }
        eof(self.file)?;
        (self.progress)(Progress {
            pass: if self.second { 2 } else { 1 },
            done: self.consumed,
            total: self.h.len,
        })?;
        Ok(index.map(|index| index.records))
    }
}
impl Unlocked {
    fn pass(
        &mut self,
        tags: &mut [u8],
        out: Option<(&[Record], &mut Transaction)>,
        progress: &mut ProgressFn<'_>,
    ) -> Result<Option<Vec<Record>>> {
        let mut stream = Stream {
            file: &mut self.source.file,
            h: &self.source.h,
            key: &self.key,
            tags,
            second: out.is_some(),
            frame: 0,
            consumed: 0,
            at: 0,
            end: 0,
            buf: bytes(BLOCK)?,
            progress,
        };
        stream.walk(out)
    }
    pub(crate) fn archive(
        mut self,
        name: Option<&str>,
        progress: &mut ProgressFn<'_>,
    ) -> Result<()> {
        let mut tags = bytes(self.source.h.frames as usize * 16)?;
        let records = self.pass(&mut tags, None, progress)?.ok_or(Resource)?;
        let Some(name) = name else { return Ok(()) };
        let dest = Destination::check(&self.source.anchor, name, &records)?;
        self.source.rewind_checked()?;
        let mut tx = dest.begin(name, records.len())?;
        let result = (|| {
            self.pass(&mut tags, Some((&records, &mut tx)), progress)?;
            self.source.rewind_checked()?;
            tx.commit(&records, progress)
        })();
        if let Err(err) = result {
            tx.rollback()?;
            return Err(err);
        }
        Ok(())
    }
}
