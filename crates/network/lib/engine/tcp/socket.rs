//! Socket construction for guest-facing smoltcp TCP relays.

use smoltcp::socket::tcp;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Create a guest-facing TCP socket using the configured Nagle policy.
pub(crate) fn new_guest_socket(
    rx_capacity: usize,
    tx_capacity: usize,
    nagle: bool,
) -> tcp::Socket<'static> {
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; rx_capacity]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; tx_capacity]);
    let mut socket = tcp::Socket::new(rx_buf, tx_buf);

    // Nagle can stall a guest waiting for the short tail of a message.
    socket.set_nagle_enabled(nagle);
    socket
}
