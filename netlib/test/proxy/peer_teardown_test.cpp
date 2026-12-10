// Peer teardown classification for relayed TCP connections (peer_teardown.h).
//
// tcp_proxy_socket.h logs a client or remote reset during a relay at debug level and keeps the
// warning for other socket failures. These tests pin that split. The header has no Windows
// dependencies, so this file also builds outside the Windows test project (see
// netlib/test/portable/run-portable-tests.sh).

#include "pch.h"
#include "../../src/proxy/peer_teardown.h"

TEST(PeerTeardownTest, ResetAndAbortEndTheSessionNormally)
{
    EXPECT_TRUE(proxy::is_peer_teardown_error(10054)); // WSAECONNRESET
    EXPECT_TRUE(proxy::is_peer_teardown_error(10053)); // WSAECONNABORTED
    EXPECT_TRUE(proxy::is_peer_teardown_error(10057)); // WSAENOTCONN after a reset
    EXPECT_TRUE(proxy::is_peer_teardown_error(10058)); // WSAESHUTDOWN after SD_BOTH
}

TEST(PeerTeardownTest, OtherSocketFailuresRemainWarnings)
{
    EXPECT_FALSE(proxy::is_peer_teardown_error(0));
    EXPECT_FALSE(proxy::is_peer_teardown_error(10038)); // WSAENOTSOCK
    EXPECT_FALSE(proxy::is_peer_teardown_error(10055)); // WSAENOBUFS
    EXPECT_FALSE(proxy::is_peer_teardown_error(10060)); // WSAETIMEDOUT
    EXPECT_FALSE(proxy::is_peer_teardown_error(10065)); // WSAEHOSTUNREACH
}