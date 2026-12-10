#pragma once

namespace proxy
{
    /**
     * @brief Winsock error codes that end a relayed TCP connection normally.
     *
     * A client that closes abruptly, as IDEs, Java processes, and remote desktop clients do,
     * resets its socket, so the next receive or send on the relayed connection fails with
     * WSAECONNRESET. A peer that aborts the connection gives WSAECONNABORTED. Shutting down a
     * socket the peer has already reset gives WSAENOTCONN, and sending after SD_BOTH gives
     * WSAESHUTDOWN. These mean the session is ending, not that the proxy failed. The session is
     * still torn down in full; only the log level changes.
     */
    inline constexpr int kWsaEConnAborted = 10053;  // WSAECONNABORTED
    inline constexpr int kWsaEConnReset = 10054;    // WSAECONNRESET
    inline constexpr int kWsaENotConn = 10057;      // WSAENOTCONN
    inline constexpr int kWsaEShutdown = 10058;     // WSAESHUTDOWN

    /**
     * @brief Returns true when @p error is a normal teardown code for a relayed TCP connection.
     */
    [[nodiscard]] constexpr bool is_peer_teardown_error(const int error) noexcept
    {
        return error == kWsaEConnAborted || error == kWsaEConnReset ||
               error == kWsaENotConn || error == kWsaEShutdown;
    }
}