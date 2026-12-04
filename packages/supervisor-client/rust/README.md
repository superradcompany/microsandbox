# microsandbox-supervisor-client

Typed Rust client for the local microsandbox supervisor protocol.

The client writes the `MSBS` selector, negotiates generation 1 with CBOR hello/welcome records, and then reuses the shared framed client for unary operations and watch streams. Construct `SupervisorClientConfig` with the SDK process identity and digest of the canonical microsandbox home; no process is started implicitly by this package.

Enable the `uds` feature for Unix socket paths or `named-pipe` for Windows pipe paths. Caller-owned transports and connectors remain available without either native transport feature.

The home digest identifies the endpoint, not its configuration. Clients representing an SDK context must immediately call `bind_host_policy` with that context's expected host policy, on every connection including reconnect. A mismatch drops the connection before an operation is sent and reports the setting name, not its value. A raw client without a local SDK context operates under the server's existing policy; it cannot set the server's policy in the handshake.

```rust,no_run
use microsandbox_supervisor_client::{GetSupervisorStatus, SupervisorClient, SupervisorClientConfig};

# async fn example(config: SupervisorClientConfig) -> Result<(), Box<dyn std::error::Error>> {
let client = SupervisorClient::connect("/run/user/1000/microsandbox/supervisor.sock", config).await?;
let status = client.request_typed(&GetSupervisorStatus).await?;
println!("catalog revision: {}", status.catalog_revision);
# Ok(())
# }
```
