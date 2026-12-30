//! Embebe en el binario el commit del árbol con el que se compiló.
//!
//! La evidencia tiene que nombrar el código que CORRIÓ, no el `HEAD` del árbol
//! en el momento de escribir el archivo: un binario viejo sobre un árbol nuevo
//! (un `target/` que no se reconstruyó) firmaría con un commit que no es el
//! suyo. Si no hay git, o el árbol no es un repositorio, el valor dice que no
//! se sabe en vez de inventar uno. Si las fuentes tienen cambios sin commitear,
//! lleva `-sucio`: ese commit no es lo que se compiló, y la receta lo rechaza.
//!
//! `scripts/check-driver-commit.sh` lo comprueba en un clon y en un worktree.

use std::path::Path;
use std::process::Command;

const SIN_COMMIT: &str = "desconocido (compilado sin git)";
const SUCIO: &str = "-sucio";

/// Lo que entra al driver, desde la raíz del repositorio. Los `target/` de los
/// guests viven adentro de `crates/`: por eso se vigilan archivos y no directorios.
const FUENTES: [&str; 6] = [
    ":(top)crates",
    ":(top)cmd/zkvm",
    ":(top)Cargo.toml",
    ":(top)Cargo.lock",
    ":(top)rust-toolchain.toml",
    ":(top).cargo",
];

/// La salida de git, o `None` si falla. Sin tomar locks: esto corre en cada build.
fn git(args: &[&str]) -> Option<String> {
    let salida = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .output()
        .ok()?;
    if !salida.status.success() {
        return None;
    }
    String::from_utf8(salida.stdout).ok()
}

fn commit_corto() -> Option<String> {
    let texto = git(&["rev-parse", "--short=7", "HEAD"])?;
    let commit = texto.trim();
    let es_hexa = !commit.is_empty() && commit.chars().all(|c| c.is_ascii_hexdigit());
    es_hexa.then(|| commit.to_string())
}

/// Un árbol que no se puede mirar se declara sucio.
fn sucio() -> bool {
    let mut args = vec!["status", "--porcelain", "--untracked-files=all", "--"];
    args.extend(FUENTES);
    git(&args).is_none_or(|cambios| !cambios.is_empty())
}

/// Cargo vuelve a correr esto si el archivo cambia, y también siempre que no exista.
fn vigilar(ruta: &str) {
    println!("cargo:rerun-if-changed={ruta}");
}

/// `HEAD` y la rama a la que apunta. Las rutas las da git: en un worktree `.git`
/// es un archivo, `HEAD` es propio y las ramas viven en el repositorio principal.
fn vigilar_head() {
    let ruta = |nombre: &str| git(&["rev-parse", "--git-path", nombre]);
    if let Some(head) = ruta("HEAD") {
        vigilar(head.trim());
    }
    let Some(rama) = git(&["symbolic-ref", "--quiet", "HEAD"]) else {
        return; // HEAD suelto: el commit está en el archivo mismo.
    };
    let Some(suelta) = ruta(rama.trim()) else {
        return;
    };
    if Path::new(suelta.trim()).exists() {
        vigilar(suelta.trim());
        return;
    }
    // Empaquetada: el próximo commit no toca `packed-refs`, crea el archivo de la
    // rama. Se vigila también el directorio más cercano de los que ya existen.
    if let Some(empaquetadas) = ruta("packed-refs") {
        vigilar(empaquetadas.trim());
    }
    if let Some(cerca) = Path::new(suelta.trim())
        .ancestors()
        .skip(1)
        .find(|p| p.exists())
    {
        vigilar(&cerca.to_string_lossy());
    }
}

/// Las fuentes, versionadas o no, para que `-sucio` aparezca y se vaya con ellas.
fn vigilar_fuentes() {
    let mut args = vec![
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
    ];
    args.extend(FUENTES);
    if let Some(lista) = git(&args) {
        lista
            .split('\0')
            .filter(|f| !f.is_empty())
            .for_each(vigilar);
    }
}

fn main() {
    let commit = match commit_corto() {
        Some(commit) if sucio() => format!("{commit}{SUCIO}"),
        Some(commit) => commit,
        None => SIN_COMMIT.to_string(),
    };
    println!("cargo:rustc-env=ZKVM_COMMIT={commit}");
    vigilar_head();
    vigilar_fuentes();
    vigilar("build.rs");
}
