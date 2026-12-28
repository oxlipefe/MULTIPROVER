//! De qué revisión de la especificación salieron los fixtures que se corrieron.
//!
//! [`AMSTERDAM_REVISION`] dice qué es Amsterdam en este motor. Acá se la contrasta
//! con lo que el release publica: cada fixture lleva en su `_info.url` el commit de
//! `ethereum/execution-specs` del que se generó, y los tests de un EIP viven en
//! `amsterdam/eip<N>_…`. Lo segundo es la lista de EIPs **con tests**, no la que el
//! fork declara en la especificación: un EIP declarado y sin un solo test no se ve.

use std::collections::BTreeSet;

use repo_b_common::spec::{AMSTERDAM_REVISION, SpecRevision};
use serde_json::Value;

/// Lo que precede al commit en el `_info.url` de un fixture.
const COMMIT_PREFIX: &str = "https://github.com/ethereum/execution-specs/blob/";

/// El directorio que agrupa los tests de los EIPs de Amsterdam.
const FORK_DIR: &str = "amsterdam";

#[derive(Debug, Default)]
pub struct Observed {
    commits: BTreeSet<String>,
    eips: BTreeSet<u16>,
    /// Un test que no dice de dónde salió. Se guarda uno, para nombrarlo.
    unsourced: Option<String>,
}

impl Observed {
    /// Suma un archivo de fixtures: su ruta relativa y su contenido. El commit se
    /// lee del `_info.url` de cada test y de ningún otro lado: una URL igual en una
    /// descripción no dice de dónde salió el test. Un archivo sin tests no lo
    /// dice tampoco.
    pub fn file(&mut self, label: &str, root: &Value) {
        if root.as_object().is_none_or(serde_json::Map::is_empty) {
            self.unsourced.get_or_insert_with(|| label.to_owned());
        }
        for (name, test) in root.as_object().into_iter().flatten() {
            match commit_of(test) {
                Some(commit) if self.commits.contains(commit) => {}
                Some(commit) => {
                    self.commits.insert(commit.to_owned());
                }
                None => {
                    self.unsourced
                        .get_or_insert_with(|| format!("{label}::{name}"));
                }
            }
        }
        self.eips.extend(eip_of(label));
    }

    /// Solo el commit, para el eje `state_test`: hay EIPs de Amsterdam que solo
    /// existen a nivel de bloque, así que ahí la lista de EIPs no se puede exigir.
    ///
    /// # Errors
    /// Un fixture salió de otro commit o no dice de cuál.
    pub fn check_commit(&self) -> Result<(), String> {
        self.check_commit_against(&AMSTERDAM_REVISION)
    }

    /// # Errors
    /// Un fixture salió de otro commit o no dice de cuál, o los EIPs con tests no
    /// son los de la revisión.
    pub fn check(&self) -> Result<(), String> {
        self.check_against(&AMSTERDAM_REVISION)
    }

    pub(crate) fn check_commit_against(&self, revision: &SpecRevision) -> Result<(), String> {
        if let Some(label) = &self.unsourced {
            return Err(format!("{label} no dice de qué commit salió"));
        }
        if !self.commits.iter().eq([revision.commit]) {
            return Err(format!(
                "los fixtures salieron de {:?} y el motor declara {}",
                self.commits, revision.commit
            ));
        }
        Ok(())
    }

    fn check_against(&self, revision: &SpecRevision) -> Result<(), String> {
        self.check_commit_against(revision)?;
        if !self.eips.iter().eq(revision.eips) {
            return Err(format!(
                "los EIPs de Amsterdam con tests son {:?} y el motor declara {:?}",
                self.eips, revision.eips
            ));
        }
        Ok(())
    }
}

/// El commit del que se generó un test, según su `_info.url`.
fn commit_of(test: &Value) -> Option<&str> {
    let url = test.get("_info")?.get("url")?.as_str()?;
    let (commit, _) = url.strip_prefix(COMMIT_PREFIX)?.split_once('/')?;
    Some(commit).filter(|commit| !commit.is_empty())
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

    fn sourced(commit: &str) -> Value {
        serde_json::json!({"_info": {"url": format!("{COMMIT_PREFIX}{commit}/tests/x.py#L1")}})
    }

    fn url(commit: &str) -> Value {
        serde_json::json!({"t": sourced(commit)})
    }

    fn observed(files: &[(&str, Value)]) -> Observed {
        let mut seen = Observed::default();
        for (label, raw) in files {
            seen.file(label, raw);
        }
        seen
    }

    fn healthy() -> Vec<(&'static str, Value)> {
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
        let unsourced = "b/for_osaka/x.json::u no dice de qué commit salió";
        let two = "los fixtures salieron de {\"aaaa\", \"bbbb\"} y el motor declara aaaa";
        let good = sourced("aaaa");
        for (root, reason) in [
            (url("bbbb"), two),
            (serde_json::json!({"t": good, "u": sourced("bbbb")}), two),
            // Un test sin origen no se tapa con otro del mismo archivo que sí lo dice.
            (serde_json::json!({"t": good, "u": {}}), unsourced),
            (
                serde_json::json!({"t": good, "u": {"_info": {"url": 7}}}),
                unsourced,
            ),
            (serde_json::json!({"t": good, "u": sourced("")}), unsourced),
        ] {
            let mut files = healthy();
            files.push(("b/for_osaka/x.json", root));
            let seen = observed(&files);
            for result in [
                seen.check_against(&REVISION),
                seen.check_commit_against(&REVISION),
            ] {
                assert_eq!(result, Err(reason.to_owned()));
            }
        }
        let mut empty = observed(&healthy());
        empty.file("b/for_osaka/x.json", &serde_json::json!({}));
        assert_eq!(
            empty.check_against(&REVISION),
            Err("b/for_osaka/x.json no dice de qué commit salió".to_owned())
        );
        assert!(Observed::default().check_against(&REVISION).is_err());
    }

    /// El commit sale de `_info.url`: el correcto escrito en otro campo no vale, y
    /// uno ajeno en otro campo no molesta.
    #[test]
    fn only_the_info_url_says_where_a_test_comes_from() {
        let link = |commit: &str| format!("{COMMIT_PREFIX}{commit}/tests/x.py");
        let mut elsewhere = healthy();
        elsewhere.push((
            "b/for_osaka/x.json",
            serde_json::json!({"u": {"url": link("aaaa"), "_info": {"description": link("aaaa")}}}),
        ));
        assert_eq!(
            observed(&elsewhere).check_against(&REVISION),
            Err("b/for_osaka/x.json::u no dice de qué commit salió".to_owned())
        );

        let mut mentioned = sourced("aaaa");
        mentioned["_info"]["description"] = link("bbbb").into();
        let mut files = healthy();
        files.push(("b/for_osaka/x.json", serde_json::json!({"t": mentioned})));
        assert_eq!(observed(&files).check_against(&REVISION), Ok(()));
    }

    /// Al eje que no cubre todos los EIPs se le exige el commit y nada más.
    #[test]
    fn the_commit_alone_does_not_demand_the_eips() {
        let seen = observed(&healthy().split_off(1));
        assert_eq!(seen.check_commit_against(&REVISION), Ok(()));
        assert!(seen.check_against(&REVISION).is_err());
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
