pub mod error;
pub mod types;

// Re-export generated gRPC code (built by tonic-build in build.rs of crates that depend on this)
pub mod proto {
    tonic::include_proto!("rift");
}
