//! `~.` and the other sequences that `quish` itself reacts to, as in `ssh`. They
//! count only at the start of a line, and only if the input is a terminal.

use serde::Deserialize;

/// What starts a sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub(crate) enum Escape {
    Off,
    Char(u8),
}

impl Default for Escape {
    fn default() -> Self {
        Self::Char(b'~')
    }
}

impl std::str::FromStr for Escape {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.as_bytes() {
            b"none" => Ok(Self::Off),
            // `.` and `?` name the actions.
            [c] if c.is_ascii_punctuation() && !b".?".contains(c) => Ok(Self::Char(*c)),
            _ => Err("expected `none` or one punctuation character other than `.` and `?`"),
        }
    }
}

impl TryFrom<String> for Escape {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Position {
    LineStart,
    /// After an escape character at the start of a line, which was not sent yet.
    Escaped,
    Line,
}

/// What a chunk of input turned out to be.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Typed {
    /// For the server.
    pub(crate) data: Vec<u8>,
    pub(crate) help: bool,
    /// Whatever followed in the chunk is gone.
    pub(crate) disconnect: bool,
}

/// Finds the sequences in input that arrives in chunks of any size.
pub(crate) struct Filter {
    escape: Escape,
    position: Position,
}

impl Filter {
    pub(crate) fn new(escape: Escape) -> Self {
        Self {
            escape,
            position: Position::LineStart,
        }
    }

    pub(crate) fn feed(&mut self, input: &[u8]) -> Typed {
        let mut typed = Typed::default();
        let Escape::Char(escape) = self.escape else {
            typed.data = input.to_vec();
            return typed;
        };
        typed.data.reserve(input.len() + 1);
        for &byte in input {
            if self.position == Position::LineStart && byte == escape {
                self.position = Position::Escaped;
                continue;
            }
            if self.position == Position::Escaped {
                match byte {
                    b'.' => {
                        typed.disconnect = true;
                        return typed;
                    }
                    b'?' => {
                        typed.help = true;
                        self.position = Position::LineStart;
                        continue;
                    }
                    _ if byte == escape => {}
                    _ => typed.data.push(escape),
                }
            }
            typed.data.push(byte);
            self.position = if matches!(byte, b'\r' | b'\n') {
                Position::LineStart
            } else {
                Position::Line
            };
        }
        typed
    }

    /// The input is over. An escape character at its very end was just input.
    pub(crate) fn finish(&mut self) -> Option<u8> {
        match (self.position, self.escape) {
            (Position::Escaped, Escape::Char(escape)) => {
                self.position = Position::Line;
                Some(escape)
            }
            _ => None,
        }
    }

    /// For a terminal in raw mode.
    pub(crate) fn help(&self) -> String {
        let Escape::Char(escape) = self.escape else {
            return String::new();
        };
        let c = char::from(escape);
        format!(
            "\r\nAt the start of a line:\r\n \
             {c}.  disconnect\r\n \
             {c}{c}  send one {c}\r\n \
             {c}?  show this list\r\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn typed(input: &[u8]) -> Typed {
        Filter::new(Escape::default()).feed(input)
    }

    #[test]
    fn sequences_count_only_at_the_start_of_a_line() {
        for (input, data) in [
            (&b"~~"[..], &b"~"[..]),
            (b"~~.", b"~."),
            (b"~x", b"~x"),
            (b"a~.", b"a~."),
            (b"\r~\n~~", b"\r~\n~"),
            (b"~x~.", b"~x~."),
        ] {
            let expected = Typed {
                data: data.into(),
                ..Default::default()
            };
            assert_eq!(typed(input), expected, "{input:?}");
        }
        for input in ["~.", "ls\r~.", "ls\n~.rest", "~\r~."] {
            let typed = typed(input.as_bytes());
            assert!(typed.disconnect, "{input:?}");
            assert!(!typed.data.ends_with(b"rest"));
        }
        // The list leaves the line as it was.
        let typed = typed(b"~?~.");
        assert!(typed.help && typed.disconnect && typed.data.is_empty());
    }

    #[test]
    fn held_back_character_is_sent_when_the_input_ends() {
        let mut filter = Filter::new(Escape::default());
        assert_eq!(filter.feed(b"~"), Typed::default());
        assert_eq!(filter.finish(), Some(b'~'));
        assert_eq!(filter.finish(), None);
    }

    #[test]
    fn another_character_or_none_replaces_the_tilde() {
        let parse = |text: &str| text.parse::<Escape>();
        assert_eq!(parse("none"), Ok(Escape::Off));
        assert_eq!(parse("^"), Ok(Escape::Char(b'^')));
        for invalid in ["", ".", "?", "a", "1", " ", "\r", "~~", "é", "None"] {
            assert!(parse(invalid).is_err(), "{invalid:?}");
        }
        assert!(Filter::new(Escape::Char(b'^')).feed(b"^.").disconnect);
        assert_eq!(Filter::new(Escape::Char(b'^')).feed(b"~.").data, b"~.");
        assert_eq!(Filter::new(Escape::Off).feed(b"~.\r~?").data, b"~.\r~?");
    }

    proptest! {
        #[test]
        fn chunks_do_not_matter_and_other_input_stays_as_it_is(
            input in proptest::collection::vec(proptest::sample::select(b"~.?\r\nab\0\xff".to_vec()), 0..40),
            sizes in proptest::collection::vec(1usize..5, 40),
        ) {
            let whole = typed(&input);
            let mut filter = Filter::new(Escape::default());
            let mut parts = Typed::default();
            let mut rest = &input[..];
            for size in sizes {
                let (chunk, tail) = rest.split_at(size.min(rest.len()));
                rest = tail;
                let part = filter.feed(chunk);
                parts.data.extend(part.data);
                parts.help |= part.help;
                parts.disconnect |= part.disconnect;
                if parts.disconnect {
                    break;
                }
            }
            prop_assert_eq!(&parts, &whole);
            let escaped = input.first() == Some(&b'~')
                || input.windows(2).any(|w| matches!(w, [b'\r' | b'\n', b'~']));
            if !escaped {
                prop_assert_eq!(whole.data, input);
            }
        }
    }
}
