//! De qué revisión de la especificación salieron los fixtures que se corrieron.
//!
//! [`AMSTERDAM_REVISION`] dice qué es Amsterdam en este motor. Acá se la contrasta
//! con lo que el release publica: cada fixture lleva en su `_info.url` el commit de
//! `ethereum/execution-specs` del que se generó, y los tests de un EIP viven en
//! `amsterdam/eip<N>_…`. Lo segundo es la lista de EIPs **con tests**, no la que el
//! fork declara en la especificación: un EIP declarado y sin un solo test no se ve.

use std::collections::BTreeSet;

use repo_b_common::spec::{AMSTERDAM_REVISION, SpecRevision};

/// Lo que precede al commit en el `_info.url` de un fixture.
const COMMIT_PREFIX: &str = "github.com/ethereum/execution-specs/blob/";

/// El directorio que agrupa los tests de los EIPs de Amsterdam.
const FORK_DIR: &str = "amsterdam";

#[derive(Debug, Default)]
pub struct Observed {
    commits: BTreeSet<String>,
    eips: BTreeSet<u16>,
    /// Un archivo que no dice de dónde salió. Se guarda uno, para nombrarlo.
    unsourced: Option<String>,
}

impl Observed {
    /// Suma un archivo de fixtures: su ruta relativa y su texto.
    pub fn file(&mut self, label: &str, raw: &str) {
        let mut sourced = false;
        for rest in raw.split(COMMIT_PREFIX).skip(1) {
            let commit = rest.split('/').next().unwrap_or_default();
            sourced = true;
            if !self.commits.contains(commit) {
                self.commits.insert(commit.to_owned());
            }
        }
        if !sourced {
            self.unsourced.get_or_insert_with(|| label.to_owned());
        }
        self.eips.extend(eip_of(label));
    }

    /// # Errors
    /// Un fixture salió de otro commit o no dice de cuál, o los EIPs con tests no
    /// son los de la revisión.
    pub fn check(&self) -> Result<(), String> {
        self.check_against(&AMSTERDAM_REVISION)
    }

    fn check_against(&self, revision: &SpecRevision) -> Result<(), String> {
        if let Some(label) = &self.unsourced {
            return Err(format!("{label} no dice de qué commit salió"));
        }
        if !self.commits.iter().eq([revision.commit]) {
            return Err(format!(
                "los fixtures salieron de {:?} y el motor declara {}",
                self.commits, revision.commit
            ));
        }
        if !self.eips.iter().eq(revision.eips) {
            return Err(format!(
                "los EIPs de Amsterdam con tests son {:?} y el motor declara {:?}",
                self.eips, revision.eips
            ));
        }
        Ok(())
    }
}

/// El EIP de un archivo bajo `…/amsterdam/eip<N>_…/`.
fn eip_of(label: &str) -> Option<u16> {
    let mut parts = label.split('/');
    parts.find(|part| *part == FORK_DIR)?;
    let (number, _) = parts.next()?.strip_prefix("eip")?.split_once('_')?;
    number.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVISION: SpecRevision = SpecRevision {
        tag: "tests@v0",
        commit: "aaaa",
        eips: &[7708, 7843],
    };

    fn url(commit: &str) -> String {
        format!(r#""url":"https://{COMMIT_PREFIX}{commit}/tests/x.py#L1""#)
    }

    fn observed(files: &[(&str, String)]) -> Observed {
        let mut seen = Observed::default();
        for (label, raw) in files {
            seen.file(label, raw);
        }
        seen
    }

    fn healthy() -> Vec<(&'static str, String)> {
        vec![
            (
                "b/for_amsterdam/amsterdam/eip7843_slotnum/a.json",
                url("aaaa"),
            ),
            ("b/for_amsterdam/amsterdam/eip7708_logs/a.json", url("aaaa")),
            ("b/for_osaka/osaka/eip7951_p256/a.json", url("aaaa")),
        ]
    }

    #[test]
    fn the_declared_revision_is_accepted() {
        assert_eq!(observed(&healthy()).check_against(&REVISION), Ok(()));
    }

    #[test]
    fn another_commit_or_none_is_rejected() {
        for raw in [url("bbbb"), url("aaaa") + &url("bbbb"), "{}".to_owned()] {
            let mut files = healthy();
            files.push(("b/for_osaka/x.json", raw.clone()));
            assert!(observed(&files).check_against(&REVISION).is_err(), "{raw}");
        }
        assert!(Observed::default().check_against(&REVISION).is_err());
    }

    #[test]
    fn an_eip_too_many_or_too_few_is_rejected() {
        let mut more = healthy();
        more.push(("b/for_amsterdam/amsterdam/eip8024_dupn/a.json", url("aaaa")));
        let fewer = healthy().split_off(1);
        for files in [more, fewer] {
            assert!(
                observed(&files).check_against(&REVISION).is_err(),
                "{files:?}"
            );
        }
    }
}
