use super::*;
use std::io::Cursor;

#[derive(Default)]
struct Link {
    inbound: Cursor<Vec<u8>>,
    sent: Vec<u8>,
}
impl Read for Link {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.inbound.read(b)
    }
}
impl Write for Link {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.sent.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn no_admission_no_body() {
    let mut link = Link {
        inbound: Cursor::new(vec![1; 128]),
        ..Link::default()
    };
    assert!(accept(&mut link, &[0; 122], 3, |_| panic!("unauthorized")).is_err());
    assert!(link.sent.is_empty());
    assert_eq!(link.inbound.position(), 126);
}
#[test]
fn retry_does_not_send_body() {
    let mut link = Link {
        inbound: Cursor::new([b"SRU1".as_slice(), &[0; 122]].concat()),
        ..Link::default()
    };
    accept(&mut link, &[0; 122], 3, |_| Ok([9; 186])).unwrap();
    assert_eq!(link.sent, [&[2][..], &[9; 186]].concat());
    let mut sender = Link {
        inbound: Cursor::new(link.sent),
        ..Link::default()
    };
    assert_eq!(
        send(&mut sender, &[0; 122], 3, io::empty()).unwrap(),
        [9; 186]
    );
    assert_eq!(sender.sent.len(), 126);
}
#[test]
fn accepted_body_is_bounded_and_truncation_never_acknowledged() {
    for bytes in [b"ab".as_slice(), b"abcd".as_slice()] {
        let mut link = Link {
            inbound: Cursor::new([b"SRU1".as_slice(), &[0; 122], bytes].concat()),
            ..Link::default()
        };
        let result = accept(&mut link, &[0; 122], 3, |body| {
            let mut data = Vec::new();
            body.read_to_end(&mut data)?;
            assert!(data.len() <= 3);
            Ok([4; 186])
        });
        if bytes.len() < 3 {
            assert!(result.is_err());
            assert_eq!(link.sent, [1]);
        } else {
            result.unwrap();
            assert_eq!(link.sent[..2], [1, 2]);
        }
    }
}
