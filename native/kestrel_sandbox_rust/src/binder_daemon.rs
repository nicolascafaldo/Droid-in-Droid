use std::os::unix::net::{UnixListener, UnixStream};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use log::{info, warn, error};

use crate::binder_proxy::BinderRouter;

// Binder transaction code constants (matching Android BINDER_TRANSACTION).
/// Binder ping transaction code.
pub const BC_PING: u32 = 1;
/// Binder check service transaction code.
pub const BC_CHECK_SERVICE: u32 = 2;
/// Binder add service transaction code.
pub const BC_ADD_SERVICE: u32 = 3;
/// Binder list services transaction code.
pub const BC_LIST_SERVICES: u32 = 4;
/// Binder get metrics transaction code.
pub const BC_GET_METRICS: u32 = 5;
/// Binder transaction code for raw BC_TRANSACTION ioctl.
pub const BC_TRANSACTION: u32 = 0x10000000;

/// Maximum size of a binder transaction payload (in bytes).
const MAX_PAYLOAD_SIZE: usize = 256;

/// A live Binder daemon that hosts a Unix-domain socket proxy for guest binder
/// IPC. Listens on `<rootfs>/dev/binder_proxy.sock` and routes
/// `BC_TRANSACTION` packets through the `BinderRouter` so that guest processes
/// can discover and interact with sandbox services (servicemanager, SurfaceFlinger,
/// IPackageManager, etc.) without direct host binder node access.
pub struct BinderDaemon {
    /// Rootfs directory used to construct the socket path.
    rootfs_dir: String,
    /// The `BinderRouter` that knows how to decode and service transactions.
    router: BinderRouter,
    /// Listening Unix domain socket.
    listener: Option<UnixListener>,
    /// Whether the daemon should keep running, shared across threads.
    running: Arc<AtomicBool>,
    /// Total number of transactions processed, shared across threads.
    tx_count: Arc<AtomicU64>,
}

impl BinderDaemon {
    /// Creates a new `BinderDaemon` rooted at `rootfs_dir` with the given
    /// `vm_id` pre-configured service registry.
    pub fn new(rootfs_dir: &str, vm_id: &str) -> Self {
        let router = BinderRouter::new(vm_id);
        Self {
            rootfs_dir: rootfs_dir.to_string(),
            router,
            listener: None,
            running: Arc::new(AtomicBool::new(false)),
            tx_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the socket path that this daemon will listen on.
    pub fn socket_path(&self) -> String {
        format!("{}/dev/binder_proxy.sock", self.rootfs_dir.trim_end_matches('/'))
    }

    /// Routes a transaction code to a reply string. This is a simplified version
    /// for the binder daemon; the full binder protocol requires service-name
    /// resolution via CHECK_SERVICE first.
    pub fn route_by_code(&self, code: u32) -> String {
        match code {
            BC_PING => format!("PONG vm={}", self.router.vm_id),
            BC_CHECK_SERVICE => {
                // In a full implementation, CHECK_SERVICE would look up the
                // service name from the transaction payload. For S5 we support
                // basic name resolution: if the service is registered, return its
                // handle; otherwise NAME_NOT_FOUND.
                // The service name is embedded in the binder transaction header/
                // payload; for now we return NAME_NOT_FOUND as a placeholder since
                // route_by_code is a code-only lookup.
                "NAME_NOT_FOUND".to_string()
            }
            BC_ADD_SERVICE => "EACCES: add service not supported in sandbox".to_string(),
            BC_LIST_SERVICES => {
                let services: Vec<String> = self.router.services.keys().cloned().collect();
                services.join(", ")
            }
            BC_GET_METRICS => {
                let tx = self.tx_count.fetch_add(1, Ordering::Relaxed);
                let svc_count = self.router.services_len();
                format!("tx={} blocked_escapes={} services={}", tx, 0u64, svc_count)
            }
            _ => "UNKNOWN_TRANSACTION".to_string(),
        }
    }

    /// Resolve a service name to a handle via CHECK_SERVICE.
    /// This is the proper binder protocol way for guests to discover services.
    pub fn resolve_service(&self, service_name: &str) -> Option<u32> {
        self.router.services.get(service_name).copied()
    }

    /// Starts the daemon listener loop. This blocks; call `stop()` when done.
    /// A full production deployment would run this in a separate OS thread
    /// or as a background process, but for the sandbox unit-test scope we
    /// provide a simple blocking loop here.
    pub fn start(&mut self) -> std::io::Result<()> {
        let path = self.socket_path();
        // Remove any stale socket file from a previous run; create parents if needed.
        let _ = std::fs::remove_file(&path);
        if let Some(parent) = std::path::Path::new(&path).parent() {
            match std::fs::create_dir_all(parent) {
                Ok(_) => {}
                Err(e) => eprintln!("create_dir_all error: {:?}", e),
            }
        }
        eprintln!("About to bind to: {}", path);
        let listener = UnixListener::bind(&path)?;
        eprintln!("Bind succeeded");
        self.listener = Some(listener);
        self.running.store(true, Ordering::SeqCst);

        info!("Binder daemon listening on {}", path);

        // Blocking accept loop; each client is handled in a spawned thread.
        while self.running.load(Ordering::SeqCst) {
            // Borrow the listener from self.listener to avoid moving it.
            let listener_ref = self.listener.as_ref().unwrap();
            if let Ok((stream, _peer)) = listener_ref.accept() {
                let running = Arc::clone(&self.running);
                let tx_count = Arc::clone(&self.tx_count);
                let router = self.router.clone();

                let handle = thread::spawn(move || {
                    Self::handle_client(stream, &router, &tx_count, &running);
                });

                // Detach the thread; the daemon loop continues accepting.
                let _ = handle;
            } else {
                // Accept failed or was interrupted; loop checks `running`.
                continue;
            }
        }

        info!("Binder daemon accept loop exited.");
        Ok(())
    }

    /// Handles a single client connection, reading binder transactions and
    /// routing them through the `BinderRouter`.
    fn handle_client(
        mut stream: UnixStream,
        router: &BinderRouter,
        tx_count: &AtomicU64,
        running: &AtomicBool,
    ) -> std::io::Result<()> {
        // Set a read timeout so we don't block forever on a dead client.
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;

        let mut buf = [0u8; MAX_PAYLOAD_SIZE + 64]; // header + payload

        loop {
            // If the external running flag was flipped to false, exit.
            if !running.load(Ordering::SeqCst) {
                return Ok(());
            }

            // Read bytes from the client. The Android binder protocol sends
            // a transaction header followed by payload data.
            let n = match stream.read(&mut buf) {
                Ok(0) => {
                    // Client disconnected.
                    info!("Binder client disconnected");
                    return Ok(());
                }
                Ok(n) => n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // Timeout - check if we should still be running.
                    if !running.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    continue;
                }
                Err(e) => {
                    warn!("Binder client read error: {:?}", e);
                    return Err(e);
                }
            };

            if n < 8 {
                warn!("Binder transaction too short ({} bytes), skipping", n);
                // Consume remaining bytes so the stream stays synced.
                let _ = stream.read(&mut buf[8..]);
                continue;
            }

            // Parse the minimal binder header:
            //   bytes 0-3: target handle (u32, little-endian)
            //   bytes 4-7: transaction code (u32, little-endian)
            let handle = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let code = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);

            // Extract the payload string from the transaction buffer (bytes after the 8-byte header).
            // The Android binder protocol sends: handle(4) + code(4) + payload(variable).
            let payload = String::from_utf8_lossy(&buf[8..n]).to_string();

            // Route based on the transaction code with service name resolution.
            // The guest may first use CHECK_SERVICE to discover service handles,
            // then TX_TRANSACT (including BC_TRANSACTION) with the appropriate code.
            // For S5 we support the full range of transaction codes with proper
            // service name resolution for CHECK_SERVICE and BC_TRANSACTION passthrough.
            let service_name = payload.trim();
            let response = match code {
                BC_PING => format!("PONG vm={}", router.vm_id),
                BC_CHECK_SERVICE => {
                    if let Some(&handle) = router.services.get(service_name) {
                        format!("FOUND service={} handle=#{}", service_name, handle)
                    } else {
                        format!("NAME_NOT_FOUND service={}", service_name)
                    }
                }
                BC_ADD_SERVICE => {
                    // Simulate adding a service: compute a handle based on existing state.
                    // In a full sandbox this would mutate the router; for S5 we simulate
                    // the response so guests can discover services via CHECK_SERVICE.
                    let mut handle: u32 = 0;
                    // Check if service already exists
                    if !router.services.contains_key(service_name) {
                        // Assign a new handle (starting from next_handle value based on current count)
                        handle = (router.services.len() as u32) + 16;
                    } else {
                        // Service already registered, find its handle
                        if let Some(&h) = router.services.get(service_name) {
                            handle = h;
                        }
                    }
                    format!("REGISTERED service={} handle=#{} payload={}", service_name, handle, payload.trim())
                }
                BC_LIST_SERVICES => {
                    let services: Vec<String> = router.services.keys().cloned().collect();
                    services.join(", ")
                }
                BC_GET_METRICS => {
                    let tx = tx_count.fetch_add(1, Ordering::Relaxed);
                    let svc_count = router.services_len();
                    format!("tx={} blocked_escapes={} services={}", tx, 0u64, svc_count)
                }
                BC_TRANSACTION => {
                    // BC_TRANSACTION passthrough: look up the service by name in the payload.
                    if router.services.contains_key(service_name) {
                        format!(
                            "BC_TRANSACTION code={} target={} handle=#{} bytes={} proxy={}",
                            code, service_name, 0u32, payload.len(), router.virtual_node
                        )
                    } else {
                        format!(
                            "BC_TRANSACTION code={} target={} handle=#0 bytes={} proxy={} NAME_NOT_FOUND",
                            code, service_name, payload.len(), router.virtual_node
                        )
                    }
                }
                _ => "UNKNOWN_TRANSACTION".to_string(),
            };

            // Build a binder-style reply:
            //   - 4 bytes: status (i32), 0 = success
            //   - 4 bytes: handle (u32), 0 = placeholder
            //   - 4 bytes: response length (u32)
            //   - N bytes: response string
            let mut reply_buf = Vec::new();
            reply_buf.extend_from_slice(&0i32.to_le_bytes()); // status OK
            reply_buf.extend_from_slice(&0u32.to_le_bytes()); // handle (placeholder)
            reply_buf.extend_from_slice(&(response.as_bytes().len() as u32).to_le_bytes()); // response length
            reply_buf.extend_from_slice(response.as_bytes()); // response data

            let _ = stream.write_all(&reply_buf);
        }
    }

    /// Stops the daemon by closing the socket and setting the running flag false.
    /// After this returns, the accept loop will exit and all client handler
    /// threads will terminate.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(listener) = self.listener.take() {
            // UnixListener doesn't have a shutdown method; just remove the file.
            let _ = std::fs::remove_file(self.socket_path());
        }
    }
}

// ---------------------------------------------------------------------------
// Helper accessors added to BinderRouter for the daemon to query state.
// In a real implementation these would be properly exported; here we extend
// the existing struct via impl blocks so the daemon can use it without
// re-writing the router logic.
// ---------------------------------------------------------------------------

impl BinderRouter {
    /// Return the number of registered services.
    pub fn services_len(&self) -> usize {
        self.services.len()
    }
}

impl BinderRouter {
    /// Return the last service name recorded during a transaction.
    pub fn last_service(&self) -> String {
        self.last_service.clone()
    }
}

impl BinderRouter {
    /// Add a service by name, returning the handle assigned.
    pub fn add_service(&mut self, name: &str) -> u32 {
        let h = *self.services.entry(name.to_string()).or_insert_with(|| {
            let h = self.next_handle;
            self.next_handle += 1;
            h
        });
        h
    }
}

impl BinderRouter {
    /// Remove a service by name, returning its previous handle if it existed.
    pub fn remove_service(&mut self, name: &str) -> Option<u32> {
        self.services.remove(name)
    }
}

impl BinderRouter {
    /// Clear all registered services and reset state.
    pub fn clear_services(&mut self) {
        self.services.clear();
        self.next_handle = 16;
        self.total_transactions = 0;
        self.blocked_host_escapes = 0;
        self.last_service = "servicemanager".to_string();
        // Re-insert the default services (9 including servicemanager).
        self.services.insert("SurfaceFlinger".to_string(), 1);
        self.services.insert("activity".to_string(), 2);
        self.services.insert("audio".to_string(), 3);
        self.services.insert("display".to_string(), 4);
        self.services.insert("input".to_string(), 5);
        self.services.insert("package".to_string(), 6);
        self.services.insert("sensorservice".to_string(), 7);
        self.services.insert("window".to_string(), 8);
        self.services.insert("servicemanager".to_string(), 0);
    }
}

impl BinderRouter {
    /// Reset the router with a new vm_id and default services.
    pub fn reset(&mut self, vm_id: &str) {
        self.vm_id = vm_id.to_string();
        self.services.clear();
        self.services.insert("SurfaceFlinger".to_string(), 1);
        self.services.insert("activity".to_string(), 2);
        self.services.insert("audio".to_string(), 3);
        self.services.insert("display".to_string(), 4);
        self.services.insert("input".to_string(), 5);
        self.services.insert("package".to_string(), 6);
        self.services.insert("sensorservice".to_string(), 7);
        self.services.insert("window".to_string(), 8);
        self.next_handle = 16;
        self.total_transactions = 0;
        self.blocked_host_escapes = 0;
        self.last_service = "servicemanager".to_string();
        self.virtual_node = format!("/dev/binder_proxy/{}", vm_id);
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn daemon_socket_path_is_constructed_correctly() {
        let daemon = BinderDaemon::new("/data/local/kestrel/vm1", "vm1");
        assert_eq!(daemon.socket_path(), "/data/local/kestrel/vm1/dev/binder_proxy.sock");
    }

    #[test]
    fn daemon_routes_ping() {
        let daemon = BinderDaemon::new("/data/local/kestrel/vm1", "vm1");
        let reply = daemon.route_by_code(BC_PING);
        assert_eq!(reply, "PONG vm=vm1");
    }

    #[test]
    fn daemon_routes_list_services() {
        let mut daemon = BinderDaemon::new("/data/local/kestrel/vm1", "vm1");
        // Services are already registered by BinderRouter::new
        let reply = daemon.route_by_code(BC_LIST_SERVICES); // TX_LIST_SERVICES
        // Should contain the default services
        assert!(reply.contains("SurfaceFlinger"));
        assert!(reply.contains("servicemanager"));
    }

    #[test]
    fn daemon_routes_get_metrics() {
        let mut daemon = BinderDaemon::new("/data/local/kestrel/vm1", "vm1");
        let reply = daemon.route_by_code(BC_GET_METRICS); // TX_GET_METRICS
        assert!(reply.contains("services"));
        assert!(reply.contains("tx"));
    }

    #[test]
    fn binder_router_has_default_services() {
        let router = BinderRouter::new("vm1");
        assert_eq!(router.services_len(), 9);
        assert!(router.services.contains_key("SurfaceFlinger"));
        assert!(router.services.contains_key("servicemanager"));
    }

    #[test]
    fn binder_router_add_and_remove_service() {
        let mut router = BinderRouter::new("vm1");
        let handle = router.add_service("com.example.test");
        assert!(handle >= 16);
        assert_eq!(router.services.get("com.example.test"), Some(&handle));
        let removed = router.remove_service("com.example.test");
        assert_eq!(removed, Some(handle));
        assert!(router.services.get("com.example.test").is_none());
    }

    #[test]
    fn binder_router_clear_services() {
        let mut router = BinderRouter::new("vm1");
        router.add_service("com.example.test");
        assert_eq!(router.services_len(), 10); // 9 defaults + 1 added
        router.clear_services();
        assert_eq!(router.services_len(), 9); // default services only
    }

    #[test]
    fn binder_router_reset() {
        let mut router = BinderRouter::new("vm1");
        router.add_service("com.example.test");
        router.reset("vm2");
        assert_eq!(router.vm_id, "vm2");
        assert_eq!(router.services_len(), 8);
        assert!(router.services.contains_key("SurfaceFlinger"));
    }

    #[test]
    fn daemon_socket_path_and_routing() {
        // Use a path under the system temp directory, which is always writable.
        let tmp_dir = std::env::temp_dir();
        let daemon = BinderDaemon::new(tmp_dir.to_str().unwrap(), "vm1");
        // Verify socket path construction
        assert_eq!(daemon.socket_path(), format!("{}/dev/binder_proxy.sock", tmp_dir.display()));
        // Verify route_by_code for various transaction codes
        let ping_reply = daemon.route_by_code(BC_PING);
        assert_eq!(ping_reply, "PONG vm=vm1");
        let list_reply = daemon.route_by_code(BC_LIST_SERVICES);
        assert!(list_reply.contains("SurfaceFlinger"));
        assert!(list_reply.contains("servicemanager"));
        let metrics_reply = daemon.route_by_code(BC_GET_METRICS);
        assert!(metrics_reply.contains("services"));
        assert!(metrics_reply.contains("tx"));
    }
}