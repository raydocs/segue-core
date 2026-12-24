//! The route planner tracks required paths. Only rows actually created by
//! this session, on the original interface LUID, may be removed.
use super::RouteSpec;
use std::io;

#[derive(Default)]
pub(super) struct CreatedRoutes(Vec<(RouteSpec, u64)>);

impl CreatedRoutes {
    pub(super) fn install<'a>(
        &mut self,
        specs: impl IntoIterator<Item = &'a RouteSpec>,
        mut create: impl FnMut(&RouteSpec) -> io::Result<Option<u64>>,
        mut delete: impl FnMut(&RouteSpec, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut added = Self::default();
        for spec in specs {
            // A repair means the old row disappeared. An identical row
            // concurrently restored by another owner is no longer ours.
            self.0.retain(|(row, _)| row != spec);
            match create(spec) {
                Ok(Some(luid)) => added.0.push((spec.clone(), luid)),
                Ok(None) => {}
                Err(e) => {
                    added.clear(&mut delete);
                    self.0.extend(added.0);
                    return Err(io::Error::new(e.kind(), format!("route add {spec}: {e}")));
                }
            }
        }
        self.0.extend(added.0);
        Ok(())
    }

    pub(super) fn remove(
        &mut self,
        spec: &RouteSpec,
        mut delete: impl FnMut(&RouteSpec, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(i) = self.0.iter().position(|(row, _)| row == spec) {
            delete(spec, self.0[i].1)?;
            self.0.remove(i);
        }
        Ok(())
    }

    pub(super) fn clear(&mut self, mut delete: impl FnMut(&RouteSpec, u64) -> io::Result<()>) {
        for i in (0..self.0.len()).rev() {
            let (spec, luid) = &self.0[i];
            match delete(spec, *luid) {
                Ok(()) => {
                    self.0.remove(i);
                }
                Err(e) => eprintln!("segue-kernel: delete route {spec}: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tun_setup::{windows_split_defaults, TunAddress};

    #[test]
    fn rollback_and_shutdown_never_delete_borrowed_rows() {
        let rows = windows_split_defaults(&TunAddress::default(), 7);
        let mut ours = CreatedRoutes::default();
        let mut deleted = Vec::new();
        let mut delete = |row: &RouteSpec, luid| {
            deleted.push((row.clone(), luid));
            Ok(())
        };
        ours.install(&rows[..1], |_| Ok(Some(11)), &mut delete)
            .unwrap();
        let mut results = [Ok(None), Ok(Some(12)), Err(io::Error::other("failed"))].into_iter();
        assert!(ours
            .install(&rows[1..], |_| results.next().unwrap(), &mut delete)
            .is_err());
        ours.remove(&rows[1], &mut delete).unwrap();
        ours.clear(&mut delete);
        assert_eq!(deleted, [(rows[2].clone(), 12), (rows[0].clone(), 11)]);
    }

    #[test]
    fn repair_race_relinquishes_an_externally_replaced_route() {
        let rows = windows_split_defaults(&TunAddress::default(), 7);
        let mut ours = CreatedRoutes::default();
        ours.install(&rows, |_| Ok(Some(42)), |_, _| unreachable!())
            .unwrap();
        ours.install(&rows[..1], |_| Ok(None), |_, _| unreachable!())
            .unwrap();
        let mut removed = Vec::new();
        ours.clear(|row, _| {
            removed.push(row.clone());
            Ok(())
        });
        assert_eq!(removed, rows[1..].iter().rev().cloned().collect::<Vec<_>>());
    }
}
