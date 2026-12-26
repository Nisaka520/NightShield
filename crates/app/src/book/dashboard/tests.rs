use super::*;
use usbvault_core::vault::Totp;

fn fixture<'a>(sample: &'a str, raw: &'a [u8]) -> Vault<'a> {
    let mut v = Vault {
        id: [1; 16],
        generation: 7,
        entries: Vec::new(),
    };
    v.add(Snapshot {
        title: "Example",
        username: "用户",
        group: "Alpha",
        password: sample,
        totp: Some(Totp {
            algorithm: 1,
            digits: 6,
            period: 30,
            seed: raw,
        }),
        modified: 10,
        ..Default::default()
    })
    .unwrap();
    v
}
fn row(screen: &Screen<'_>, y: u16) -> String {
    let mut skip = false;
    (0..screen.buf.area.width)
        .map(|x| screen.buf[(x, y)].symbol())
        .filter(|s| {
            let emit = !skip;
            skip = emit && s.chars().next().and_then(UnicodeWidthChar::width) == Some(2);
            emit
        })
        .collect()
}

#[test]
fn realtime_search_and_direct_actions() {
    use KeyCode::*;
    let sample = ["Synthetic", "-42-", "Example"].concat();
    let v = fixture(&sample, &[7; 20]);
    let mut b = Board::default();
    b.filter(&v);
    b.command(&v, Char('/'), 10).unwrap();
    for c in "xp 用 al".chars() {
        b.command(&v, Char(c), 10).unwrap();
    }
    assert!(b.selected() == Some(0));
    b.command(&v, Char('z'), 10).unwrap();
    assert!(b.selected().is_none());
    b.command(&v, Backspace, 10).unwrap();
    b.command(&v, Enter, 10).unwrap();
    assert!(!b.typing && b.selected() == Some(0));
    for key in ['u', 'c', 't', 's'] {
        assert!(matches!(b.command(&v,Char(key),10),Ok(Some(Action::Entry(k,0))) if k==key));
    }
    b.command(&v, Tab, 10).unwrap();
    assert!(b.audit.as_ref().is_some_and(|a| !a[0].missing));
    b.command(&v, Tab, 10).unwrap();
    assert!(b.audit.is_none());
    assert!(!fuzzy(&v.entries[0].current, &sample));
}

#[test]
fn gauge_and_screen_keep_secrets_out_of_cells_and_overlays() {
    let sample = ["synthetic", "hidden", "value"].join("-");
    let v = fixture(&sample, &[8; 20]);
    let mut b = Board::default();
    b.filter(&v);
    for (w, h) in [(62, 19), (79, 24), (160, 55)] {
        for (time, expected) in [(0, "30s"), (29, "1s"), (30, "30s")] {
            let frame = b.frame(&v, (w, h, time, 100));
            assert!(row(&frame, 12).contains(expected));
            for y in 0..h {
                assert!(!row(&frame, y).contains(&sample));
            }
            assert!(
                frame
                    .values
                    .iter()
                    .all(|&(_, _, text)| !text.contains(&sample))
            );
        }
    }
}
#[test]
fn fifth_generation_is_selectable_and_restorable() {
    use KeyCode::*;
    let sample = ["synthetic", "original"].concat();
    let mut v = fixture(&sample, &[9; 20]);
    for n in 1..=5 {
        v.entries[0].replace(Snapshot {
            title: "replacement",
            modified: 10 + n,
            ..Default::default()
        });
    }
    let mut board = Board::default();
    board.filter(&v);
    board.command(&v, Char('h'), 8).unwrap();
    for _ in 0..7 {
        board.command(&v, Down, 8).unwrap();
    }
    let screen = board.frame(&v, (62, 19, 40, 100));
    assert!(row(&screen, 14).contains("密码"));
    assert!(!row(&screen, 14).contains(&sample));
    let Some(Action::Restore(i, j)) = board.command(&v, Char('r'), 8).unwrap() else {
        panic!()
    };
    assert!(j == 4);
    v.entries[i].restore(j, 99).unwrap();
    assert!(v.entries[i].current.password == sample);
    assert!(v.entries[i].history.len() == 5);
    assert!(v.entries[i].history[0].title == "replacement");
}
