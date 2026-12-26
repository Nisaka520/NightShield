use super::{Error, Index, MAX_COUNT, Record, Result};
use crate::crypto::{BLOCK, Cost, Factors, HEADER, Header, Kind, Reader, Secret, Writer};
use std::io::{Read, Seek, SeekFrom, Write};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Enumerate,
    Encrypt,
    Verify,
    Extract,
    Sync,
}
pub type Progress<'a> = dyn FnMut(Stage, u64, u64) -> Result<()> + 'a;
pub type Feed<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

struct Encoder<'a, W> {
    output: &'a mut W,
    writer: Writer,
    buffer: Secret,
    next: u64,
    progress: &'a mut Progress<'a>,
}
impl<W: Write> Encoder<'_, W> {
    fn push(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let n = bytes.len().min(BLOCK as usize - self.buffer.len());
            self.buffer.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.buffer.len() == BLOCK as usize {
                self.frame()?
            }
        }
        Ok(())
    }
    fn frame(&mut self) -> Result<()> {
        let raw = self.writer.header().frame(self.next)?;
        let tag = self.writer.seal_next(&mut self.buffer)?;
        self.output.write_all(&raw)?;
        self.output.write_all(&self.buffer)?;
        self.output.write_all(&tag)?;
        self.buffer.zeroize();
        self.next += 1;
        let len = self.writer.header().size();
        (self.progress)(Stage::Encrypt, (self.next * BLOCK).min(len), len)
    }
}
/// Feed files in index order without passing the caller a seekable plaintext object.
pub fn encode<W: Write>(
    index: &Index,
    f: &Factors,
    cost: Cost,
    output: &mut W,
    mut source: impl FnMut(usize, &mut Feed<'_>) -> Result<()>,
    progress: &mut Progress<'_>,
) -> Result<Header> {
    let records = index.records();
    let root = records.first().ok_or(Error::Format)?;
    let writer = Writer::new(Kind::Archive, index.size(), cost, f, None)?;
    let h = writer.header().clone();
    let mut buffer = Secret::default();
    buffer
        .try_reserve_exact(BLOCK as usize)
        .map_err(|_| Error::Memory)?;
    output.write_all(h.as_bytes())?;
    let mut e = Encoder {
        output,
        writer,
        buffer,
        next: 0,
        progress,
    };
    e.push(b"PKG1")?;
    e.push(&[1 + root.dir as u8, 0, 0, 0])?;
    e.push(&(records.len() as u32).to_le_bytes())?;
    for (i, r) in records.iter().enumerate() {
        e.push(&[1 + r.dir as u8, 0])?;
        e.push(&(r.path.len() as u16).to_le_bytes())?;
        e.push(&r.size.to_le_bytes())?;
        e.push(r.path.as_bytes())?;
        if !r.dir {
            let mut left = r.size;
            source(i, &mut |b| {
                left = left.checked_sub(b.len() as u64).ok_or(Error::Changed)?;
                e.push(b)
            })?;
            if left != 0 {
                return Err(Error::Changed);
            }
        }
    }
    if !e.buffer.is_empty() {
        e.frame()?
    }
    e.writer.finish()?;
    e.output.flush()?;
    Ok(h)
}
pub fn header(source: &mut (impl Read + Seek)) -> Result<Header> {
    let physical = source.seek(SeekFrom::End(0))?;
    source.rewind()?;
    let mut raw = [0; HEADER];
    source.read_exact(&mut raw)?;
    let h = Header::parse(raw, physical)?;
    if h.kind() != Kind::Archive {
        return Err(Error::Format);
    }
    Ok(h)
}

pub struct Verified {
    header: Header,
    index: Index,
    tags: Vec<[u8; 16]>,
}
impl Verified {
    pub fn records(&self) -> &[Record] {
        self.index.records()
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn replay(
        &self,
        source: &mut (impl Read + Seek),
        f: &Factors,
        out: &mut impl Output,
        progress: &mut Progress<'_>,
    ) -> Result<()> {
        let mut frames = Frames::new(source, f, Some(self), progress)?;
        let count = frames.prefix()?;
        if count != self.records().len() {
            return Err(Error::Changed);
        }
        for (i, rec) in self.records().iter().enumerate() {
            let r = frames.record(i, count)?;
            if rec.dir != r.dir || rec.size != r.size || rec.path != r.path {
                return Err(Error::Changed);
            }
            out.begin(i, rec)?;
            frames.consume(rec.size, |b| out.write(b))?;
            out.end(rec)?;
        }
        frames.finish()?;
        Ok(())
    }
}
pub trait Output {
    fn begin(&mut self, index: usize, record: &Record) -> Result<()>;
    fn write(&mut self, data: &[u8]) -> Result<()>;
    fn end(&mut self, record: &Record) -> Result<()>;
}
pub fn verify(
    source: &mut (impl Read + Seek),
    f: &Factors,
    progress: &mut Progress<'_>,
) -> Result<Verified> {
    let mut frames = Frames::new(source, f, None, progress)?;
    let count = frames.prefix()?;
    let mut index = Index::new(count)?;
    for i in 0..count {
        let record = frames.record(i, count)?;
        let size = record.size;
        index.push(record)?;
        frames.consume(size, |_| Ok(()))?;
    }
    let header = frames.reader.header().clone();
    if index.size() != header.size() {
        return Err(Error::Format);
    }
    let tags = frames.finish()?;
    Ok(Verified {
        header,
        index,
        tags,
    })
}
struct Frames<'a, R> {
    source: &'a mut R,
    reader: Reader,
    expected: Option<&'a Verified>,
    tags: Vec<[u8; 16]>,
    next: u64,
    buffer: Secret,
    offset: usize,
    left: u64,
    root: u8,
    progress: &'a mut Progress<'a>,
}
impl<'a, R: Read + Seek> Frames<'a, R> {
    fn new(
        source: &'a mut R,
        f: &Factors,
        expected: Option<&'a Verified>,
        progress: &'a mut Progress<'a>,
    ) -> Result<Self> {
        let h = header(source)?;
        if expected.is_some_and(|v| v.header != h) {
            return Err(Error::Changed);
        }
        let mut tags = Vec::new();
        if expected.is_none() {
            tags.try_reserve_exact(h.chunks() as usize)
                .map_err(|_| Error::Memory)?;
        }
        let mut buffer = Secret::default();
        buffer
            .try_reserve_exact(BLOCK as usize)
            .map_err(|_| Error::Memory)?;
        Ok(Self {
            source,
            expected,
            tags,
            next: 0,
            buffer,
            offset: 0,
            left: h.size(),
            root: 0,
            reader: Reader::new(h, f)?,
            progress,
        })
    }
    fn refill(&mut self) -> Result<()> {
        let h = self.reader.header();
        let expected = h.frame(self.next)?;
        let mut raw = [0; 16];
        self.source.read_exact(&mut raw)?;
        if raw != expected {
            return Err(Error::Format);
        }
        let len = h.size();
        let n = (len - self.next * BLOCK).min(BLOCK) as usize;
        self.buffer.resize(n, 0);
        self.source.read_exact(&mut self.buffer)?;
        let mut tag = [0; 16];
        self.source.read_exact(&mut tag)?;
        if let Some(v) = self.expected {
            if v.tags.get(self.next as usize) != Some(&tag) {
                return Err(Error::Changed);
            }
        } else {
            self.tags.push(tag);
        }
        self.reader.open_next(&raw, &mut self.buffer, tag)?;
        self.offset = 0;
        self.next += 1;
        let stage = if self.expected.is_some() {
            Stage::Extract
        } else {
            Stage::Verify
        };
        (self.progress)(stage, (self.next * BLOCK).min(len), len)
    }
    fn consume(&mut self, mut n: u64, mut accept: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if n > self.left {
            return Err(Error::Format);
        }
        while n > 0 {
            if self.offset == self.buffer.len() {
                self.refill()?
            }
            let take = n.min((self.buffer.len() - self.offset) as u64);
            let bytes = &mut self.buffer[self.offset..self.offset + take as usize];
            accept(bytes)?;
            bytes.zeroize();
            self.offset += take as usize;
            self.left -= take;
            n -= take;
        }
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut pos = 0;
        self.consume(buf.len() as u64, |v| {
            buf[pos..pos + v.len()].copy_from_slice(v);
            pos += v.len();
            Ok(())
        })
    }
    fn prefix(&mut self) -> Result<usize> {
        let mut raw = [0; 12];
        self.read(&mut raw)?;
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        self.root = raw[4];
        if &raw[..4] != b"PKG1"
            || raw[5..8] != [0; 3]
            || !matches!(self.root, 1 | 2)
            || !(1..=MAX_COUNT).contains(&count)
            || self.root == 1 && count != 1
            || (count as u64) * 13 > self.left
        {
            return Err(Error::Format);
        }
        Ok(count)
    }
    fn record(&mut self, i: usize, count: usize) -> Result<Record> {
        let mut raw = [0; 12];
        self.read(&mut raw)?;
        let n = u16::from_le_bytes(raw[2..4].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(raw[4..12].try_into().unwrap());
        if !matches!(raw[0], 1 | 2)
            || raw[1] != 0
            || i == 0 && raw[0] != self.root
            || raw[0] == 2 && size != 0
            || !(1..=4096).contains(&n)
            || size
                .checked_add(n as u64 + 13 * (count - i - 1) as u64)
                .is_none_or(|v| v > self.left)
        {
            return Err(Error::Format);
        }
        let mut path = Zeroizing::new([0u8; 4096]);
        self.read(&mut path[..n])?;
        let s = std::str::from_utf8(&path[..n]).map_err(|_| Error::Path)?;
        let mut name = Zeroizing::new(String::new());
        name.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        name.push_str(s);
        Ok(Record::new(name, raw[0] == 2, size))
    }
    fn finish(self) -> Result<Vec<[u8; 16]>> {
        if self.left != 0 || self.offset != self.buffer.len() || self.source.read(&mut [0; 1])? != 0
        {
            return Err(Error::Format);
        }
        self.reader.finish()?;
        Ok(self.tags)
    }
}
