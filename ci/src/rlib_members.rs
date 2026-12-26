//! Compare duplicate rlib captures independently of archive header timestamps.
//! Native objects can carry executable code just like rustc codegen units.
//! Neither their count nor the input archive digest proves what was bundled.

use object::read::archive::ArchiveFile;

/// Why two archives are not the same unit's product — the first
/// disagreement [`same_members`] found.
#[derive(Debug)]
pub enum MemberDisagreement {
    /// The named side's bytes do not read as an archive at all — an rlib
    /// is always one.
    NotAnArchive {
        /// Which side failed: `"left"` or `"right"`.
        side: &'static str,
    },
    /// At one position in archive order the two rustc-member sequences
    /// name different members.
    MemberNameDiffers {
        /// The member name the left archive holds at that position.
        left: String,
        /// The member name the right archive holds there.
        right: String,
    },
    /// A archive member of the same name holds different bytes — two
    /// different compilations wrote it.
    MemberBytesDiffer {
        /// The member whose bytes disagree.
        member: String,
    },
    /// One archive's rustc-member sequence ends before the other's —
    /// the named member exists on that side only.
    MemberOnlyIn {
        /// The member present on one side only.
        member: String,
        /// Which archive holds it: `"left"` or `"right"`.
        side: &'static str,
    },
}

impl std::fmt::Display for MemberDisagreement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnArchive { side } => {
                write!(formatter, "the {side} file does not read as an archive")
            }
            Self::MemberNameDiffers { left, right } => write!(
                formatter,
                "the archive members diverge: {left} in the left archive, {right} in the right"
            ),
            Self::MemberBytesDiffer { member } => {
                write!(formatter, "archive member {member} differs")
            }
            Self::MemberOnlyIn { member, side } => {
                write!(
                    formatter,
                    "archive member {member} is present in the {side} archive only"
                )
            }
        }
    }
}

/// Require the same sequence of named members with the same contents.
///
/// # Errors
/// Reject a malformed archive or the first mismatched member.
pub fn same_members(left: &[u8], right: &[u8]) -> Result<(), MemberDisagreement> {
    let left_members = members(left, "left")?;
    let right_members = members(right, "right")?;
    let mut left_iter = left_members.iter();
    let mut right_iter = right_members.iter();
    loop {
        match (left_iter.next(), right_iter.next()) {
            (None, None) => break,
            (Some(&(name, _)), None) => {
                return Err(MemberDisagreement::MemberOnlyIn {
                    member: member_name(name),
                    side: "left",
                });
            }
            (None, Some(&(name, _))) => {
                return Err(MemberDisagreement::MemberOnlyIn {
                    member: member_name(name),
                    side: "right",
                });
            }
            (Some(&(left_name, left_data)), Some(&(right_name, right_data))) => {
                if left_name != right_name {
                    return Err(MemberDisagreement::MemberNameDiffers {
                        left: member_name(left_name),
                        right: member_name(right_name),
                    });
                }
                if left_data != right_data {
                    return Err(MemberDisagreement::MemberBytesDiffer {
                        member: member_name(left_name),
                    });
                }
            }
        }
    }
    Ok(())
}

type Member<'a> = (&'a [u8], &'a [u8]);

fn members<'a>(bytes: &'a [u8], side: &'static str) -> Result<Vec<Member<'a>>, MemberDisagreement> {
    let malformed = |_| MemberDisagreement::NotAnArchive { side };
    let archive = ArchiveFile::parse(bytes).map_err(malformed)?;
    archive
        .members()
        .map(|member| {
            let member = member.map_err(malformed)?;
            Ok((member.name(), member.data(bytes).map_err(malformed)?))
        })
        .collect()
}

/// A member name for an error message — names are bytes, not text.
fn member_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

#[cfg(test)]
mod tests {
    use super::same_members;
    use crate::object_arch::gnu_archive;

    #[test]
    fn equal_native_counts_do_not_cover_changed_bytes_or_order() {
        let left = gnu_archive(&[("lib.rmeta", b"metadata"), ("a.o", b"one"), ("b.o", b"two")]);
        let changed = gnu_archive(&[("lib.rmeta", b"metadata"), ("a.o", b"new"), ("b.o", b"two")]);
        let reordered =
            gnu_archive(&[("lib.rmeta", b"metadata"), ("b.o", b"two"), ("a.o", b"one")]);
        assert!(matches!(
            same_members(&left, &changed),
            Err(super::MemberDisagreement::MemberBytesDiffer { .. })
        ));
        assert!(matches!(
            same_members(&left, &reordered),
            Err(super::MemberDisagreement::MemberNameDiffers { .. })
        ));
        let mut timestamp = left.clone();
        // ar global header followed by the first member's name and mtime.
        timestamp[b"!<arch>\n".len() + 16] = b'1';
        same_members(&left, &timestamp).unwrap();
    }

    /// Same member names, but the `.rcgu.o` bytes differ — two
    /// different compilations, and the error names the member.
    #[test]
    fn a_different_rustc_object_disagrees() {
        let left = gnu_archive(&[
            ("lib.rmeta", b"metadata"),
            ("probe-0123.probe.0.rcgu.o", b"codegen left"),
        ]);
        let right = gnu_archive(&[
            ("lib.rmeta", b"metadata"),
            ("probe-0123.probe.0.rcgu.o", b"codegen right"),
        ]);
        let error = same_members(&left, &right).expect_err("differing codegen bytes disagree");
        assert!(
            error.to_string().contains("probe-0123.probe.0.rcgu.o"),
            "names the member: {error}"
        );
    }

    /// `lib.rmeta` is rustc's own product: differing metadata is a
    /// different unit outright.
    #[test]
    fn different_metadata_disagrees() {
        let left = gnu_archive(&[("lib.rmeta", b"metadata one")]);
        let right = gnu_archive(&[("lib.rmeta", b"metadata two")]);
        let error = same_members(&left, &right).expect_err("differing rmeta disagrees");
        assert!(error.to_string().contains("lib.rmeta"), "{error}");
    }

    /// A archive member that exists on one side only is a different unit —
    /// the error says which member and which side holds it.
    #[test]
    fn a_rustc_member_present_in_one_only_disagrees() {
        let left = gnu_archive(&[
            ("lib.rmeta", b"metadata"),
            ("probe-0123.probe.0.rcgu.o", b"codegen"),
        ]);
        let right = gnu_archive(&[("lib.rmeta", b"metadata")]);
        let error = same_members(&left, &right).expect_err("a one-sided member disagrees");
        let message = error.to_string();
        assert!(message.contains("probe-0123.probe.0.rcgu.o"), "{message}");
        assert!(message.contains("left"), "names the side: {message}");
    }

    #[test]
    fn a_missing_native_member_disagrees() {
        let left = gnu_archive(&[("lib.rmeta", b"metadata"), ("shim.o", b"native")]);
        let right = gnu_archive(&[("lib.rmeta", b"metadata")]);
        let error = same_members(&left, &right).unwrap_err();
        assert!(error.to_string().contains("shim.o"));
    }

    /// Only archives can agree at the member level — anything else is
    /// not an rlib.
    #[test]
    fn what_is_not_an_archive_disagrees() {
        let archive = gnu_archive(&[("lib.rmeta", b"metadata")]);
        let error =
            same_members(&archive, b"not an archive").expect_err("non-archive bytes disagree");
        assert!(
            error.to_string().contains("does not read as an archive"),
            "{error}"
        );
        let error =
            same_members(b"not an archive", &archive).expect_err("non-archive bytes disagree");
        assert!(
            error.to_string().contains("does not read as an archive"),
            "{error}"
        );
    }
}
