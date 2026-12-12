//! `sqlx::migrate!` embeds `services/core/migrations` at compile time, but Cargo does not know
//! about that directory: without this, adding or editing a migration would not rebuild the
//! crate, and `truvia migrate` could ship a stale set.

fn main() {
    println!("cargo:rerun-if-changed=../../migrations");
}
