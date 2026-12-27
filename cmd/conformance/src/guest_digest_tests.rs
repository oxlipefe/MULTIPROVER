//! **El digest del guest mide lo que el guest hereda del `Cargo.toml` raíz.**
//!
//! `scripts/guest-sources-digest.sh --raiz-heredada <raíz> <manifiestos...>`
//! imprime el texto de la raíz que entra al digest: todo, salvo las entradas
//! de `[workspace.dependencies]` que ningún manifiesto hereda. Estos tests
//! corren esa función sobre manifiestos sintéticos y afirman las dos
//! direcciones: lo que el guest hereda mueve el digest, y lo que no hereda no.
//! Y la tercera, la que importa más: lo que el script no sabe clasificar se
//! hashea.

use std::path::{Path, PathBuf};
use std::process::Command;

const RAIZ: &str = r#"[workspace]
members = ["crates/a"]

[workspace.dependencies]
a-dep = { version = "1.0", default-features = false }
# El juez del diferencial: solo lo usa el host.
oraculo = { version = "=1.0.0", default-features = false, features = ["std"] }
suelto = "2.0"
multi = { version = "1", features = [
    "x",
] }

[profile.release]
opt-level = 3

[patch.crates-io]
p = { path = "p" }
"#;

const CRATE_A: &str = r#"[package]
name = "a"
edition.workspace = true

[dependencies]
a-dep.workspace = true

[lints]
workspace = true
"#;

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/guest-sources-digest.sh")
}

/// Corre la función sobre una raíz y unos manifiestos escritos a un directorio
/// propio del test. Devuelve la salida, o el error con el stderr.
fn heredado(nombre: &str, raiz: &str, crates: &[&str]) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "repo-b-guest-digest-{}-{nombre}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let raiz_path = dir.join("Cargo.toml");
    std::fs::write(&raiz_path, raiz).map_err(|e| e.to_string())?;
    let mut cmd = Command::new("bash");
    cmd.arg(script()).arg("--raiz-heredada").arg(&raiz_path);
    for (i, c) in crates.iter().enumerate() {
        let p = dir.join(format!("crate-{i}.toml"));
        std::fs::write(&p, c).map_err(|e| e.to_string())?;
        cmd.arg(p);
    }
    let salida = cmd.output().map_err(|e| e.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    let salida = salida?;
    if salida.status.success() {
        Ok(String::from_utf8_lossy(&salida.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&salida.stderr).into_owned())
    }
}

fn base(nombre: &str) -> String {
    let r = heredado(nombre, RAIZ, &[CRATE_A]);
    assert!(r.is_ok(), "{r:?}");
    r.unwrap_or_default()
}

/// Lo no heredado (con su comentario) queda afuera; lo heredado y el resto
/// de la raíz quedan adentro.
#[test]
fn only_the_entries_nobody_inherits_are_left_out() {
    let b = base("forma");
    assert!(b.contains("a-dep = "), "{b}");
    assert!(!b.contains("oraculo"), "{b}");
    assert!(!b.contains("El juez del diferencial"), "{b}");
    assert!(!b.contains("suelto"), "{b}");
    assert!(b.contains("[profile.release]"), "{b}");
    assert!(b.contains("[patch.crates-io]"), "{b}");
    assert!(b.contains("multi = {"), "{b}");
}

/// (1) Cambiar la versión de algo que el guest hereda mueve el digest.
#[test]
fn an_inherited_entry_moves_the_digest() {
    let otro = RAIZ.replace(
        r#"a-dep = { version = "1.0""#,
        r#"a-dep = { version = "1.1""#,
    );
    assert_ne!(otro, RAIZ);
    assert_ne!(heredado("m1", &otro, &[CRATE_A]), Ok(base("m1-base")));
}

/// (2) Cambiar una entrada que nadie hereda —y su comentario— no lo mueve.
#[test]
fn an_entry_nobody_inherits_does_not_move_the_digest() {
    let otro = RAIZ
        .replace("=1.0.0", "=9.9.9")
        .replace("El juez del diferencial", "Otro juez")
        .replace(r#"suelto = "2.0""#, r#"suelto = "3.0""#);
    assert_ne!(otro, RAIZ);
    assert_eq!(heredado("m2", &otro, &[CRATE_A]), Ok(base("m2-base")));
}

/// (3) `[profile]` y `[patch]` entran enteros.
#[test]
fn profile_and_patch_move_the_digest() {
    let profile = RAIZ.replace("opt-level = 3", "opt-level = 2");
    let patch = RAIZ.replace(r#"path = "p""#, r#"path = "q""#);
    let b = base("m3-base");
    assert_ne!(heredado("m3-profile", &profile, &[CRATE_A]), Ok(b.clone()));
    assert_ne!(heredado("m3-patch", &patch, &[CRATE_A]), Ok(b));
}

/// (4) Una entrada multilínea no se clasifica: se hashea aunque nadie la
/// herede.
#[test]
fn a_multiline_entry_is_hashed_fail_closed() {
    let otro = RAIZ.replace(r#""x","#, r#""y","#);
    assert_ne!(otro, RAIZ);
    assert_ne!(heredado("m4", &otro, &[CRATE_A]), Ok(base("m4-base")));
}

/// (5) Heredar una entrada antes excluida la mete al digest, con cualquiera
/// de las formas y en cualquier tabla de dependencias.
#[test]
fn inheriting_an_excluded_entry_moves_the_digest() {
    let b = base("m5-base");
    let formas = [
        format!("{CRATE_A}\n[dev-dependencies]\noraculo.workspace = true\n"),
        format!(
            "{CRATE_A}\n[target.'cfg(target_os = \"zkvm\")'.dependencies]\n\
             oraculo = {{ workspace = true, features = [\"x\"] }}\n"
        ),
        format!("{CRATE_A}\n[build-dependencies]\noraculo = {{ workspace = true }}\n"),
    ];
    for (i, f) in formas.iter().enumerate() {
        let r = heredado(&format!("m5-{i}"), RAIZ, &[f]);
        assert!(
            r.as_ref().is_ok_and(|t| t.contains("oraculo")),
            "{f}\n{r:?}"
        );
        assert_ne!(r, Ok(b.clone()));
    }
    // Basta con que lo herede UNO de los manifiestos.
    let dos = heredado(
        "m5-dos",
        RAIZ,
        &[CRATE_A, "[dependencies]\nsuelto.workspace = true\n"],
    );
    assert!(dos.as_ref().is_ok_and(|t| t.contains("suelto")), "{dos:?}");
}

/// Formas válidas de heredar que el script no clasifica: ninguna excluye nada, la
/// raíz entra entera. Leerlas como "no hereda" dejaría afuera del digest algo que
/// el guest usa.
#[test]
fn an_unknown_inheritance_form_hashes_the_whole_root() {
    let formas = [
        ("tabla", "[dependencies.oraculo]\nworkspace = true\n"),
        (
            "tabla-target",
            "[target.'cfg(unix)'.dependencies.oraculo]\nworkspace = true\n",
        ),
        (
            "clave-citada",
            "[build-dependencies]\n\"oraculo\".workspace = true\n",
        ),
        (
            "tabla-inline-citada",
            "[build-dependencies]\n\"oraculo\" = { workspace = true }\n",
        ),
        (
            "tabla-inline-partida",
            "[build-dependencies]\noraculo = { features = [\n    \"x\",\n], workspace = true }\n",
        ),
        (
            "clave-interna-citada",
            "[build-dependencies]\noraculo = { \"workspace\" = true }\n",
        ),
        (
            "fin-de-linea-dos",
            "[build-dependencies]\r\noraculo.workspace = true\r\n",
        ),
    ];
    for (nombre, forma) in formas {
        let manifiesto = format!("{CRATE_A}\n{forma}");
        assert_eq!(
            heredado(nombre, RAIZ, &[&manifiesto]),
            Ok(RAIZ.to_owned()),
            "{nombre}"
        );
    }
    // La clave punteada desde la raíz del manifiesto va antes de toda tabla.
    let punteada = format!("dependencies.oraculo.workspace = true\n{CRATE_A}");
    assert_eq!(
        heredado("punteada", RAIZ, &[CRATE_A, &punteada]),
        Ok(RAIZ.to_owned()),
        "basta un manifiesto que no se reconoce"
    );
}

/// Del lado de la raíz, una entrada de `[workspace.dependencies]` escrita de una
/// forma que el script no reconoce se hashea aunque nadie la herede.
#[test]
fn an_unknown_root_entry_form_is_hashed() {
    let suelto = r#"suelto = "2.0""#;
    for (i, forma) in [
        r#""suelto" = "2.0""#,
        "suelto = '2.0'",
        r#"suelto.version = "2.0""#,
        "suelto = { version = \"2.0\", features = [\n    \"x\",\n] }",
        r#"suelto = { version = "2.0", metadata = { a = "b" } }"#,
    ]
    .iter()
    .enumerate()
    {
        let raiz = RAIZ.replace(suelto, forma);
        assert_ne!(raiz, RAIZ);
        let r = heredado(&format!("raiz-{i}"), &raiz, &[CRATE_A]);
        assert!(
            r.as_ref().is_ok_and(|t| t.contains(forma)),
            "{forma}\n{r:?}"
        );
        // Lo reconocido se sigue excluyendo: no entró por hashear todo.
        assert!(r.is_ok_and(|t| !t.contains("oraculo")), "{forma}");
    }
}

/// Una cabecera de `[workspace.dependencies]` que el script no reconoce tampoco
/// excluye nada.
#[test]
fn an_unknown_root_header_form_hashes_the_whole_root() {
    let raiz = RAIZ.replace(
        "[workspace.dependencies]",
        "[workspace.\"dependencies\"] # versiones",
    );
    assert_ne!(raiz, RAIZ);
    assert_eq!(heredado("cabecera", &raiz, &[CRATE_A]), Ok(raiz.clone()));
}
