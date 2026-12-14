#include "pb_internal.h"

// Relay: the TCP relay server and per-connection worker threads (UDP: pb_udp.c).
static volatile LONG g_handler_threads = 0;
static void transfer_handler(SOCKET client, SOCKET proxy);

// The relay is reached by packets ProxyBridge turns around so they look like they come from the
// ORIGINAL destination, so the legitimate peer address of an accepted connection is exactly the
// tracked flow's original destination (or a loopback address for local-to-local flows). The flow
// used to be looked up by the peer's source PORT alone, which is only safe while a firewall keeps
// outsiders away from the relay port; now that the relay is reachable on every network profile
// (needed for VPN adapters), another host must not be able to claim a tracked flow just by
// connecting from a matching source port.
static BOOL relay_peer_ok_v4(UINT32 peer, UINT32 orig_dest)
{
    return ((peer & 0xFF) == 127) || peer == orig_dest;
}
static BOOL relay_peer_ok_v6(const struct in6_addr *peer, const UINT8 orig_dest6[16])
{
    static const UINT8 lb6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    return memcmp(peer, lb6, 16) == 0 || memcmp(peer, orig_dest6, 16) == 0;
}

DWORD WINAPI local_proxy_server(LPVOID arg)
{
    WSADATA wsa_data;
    struct sockaddr_in addr;
    SOCKET listen_sock;
    int on = 1;

    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
    {
        log_message("WSAStartup failed (%lu)", GetLastError());
        return 1;
    }

    listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_sock == INVALID_SOCKET)
    {
        log_message("Socket creation failed (%d)", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));

    int nodelay = 1;
    setsockopt(listen_sock, IPPROTO_TCP, TCP_NODELAY, (char*)&nodelay, sizeof(nodelay));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);  // must be ANY: WinDivert swaps src/dst IPs for
    addr.sin_port = htons(g_local_relay_port); // non-loopback traffic, so redirected SYNs arrive
                                               // at the machine's real IP, not 127.0.0.1

    if (bind(listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR)
    {
        log_message("Bind failed (%d)", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    if (listen(listen_sock, SOMAXCONN) == SOCKET_ERROR)
    {
        log_message("Listen failed (%d)", WSAGetLastError());
        closesocket(listen_sock);
        WSACleanup();
        return 1;
    }

    // IPv6 loopback listener for redirected IPv6 TCP
    SOCKET listen_sock6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (listen_sock6 != INVALID_SOCKET)
    {
        int v6only = 1;
        setsockopt(listen_sock6, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&v6only, sizeof(v6only));
        setsockopt(listen_sock6, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof(on));
        setsockopt(listen_sock6, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay));
        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_any;   // same reason as IPv4: accept on any local address
        addr6.sin6_port = htons(g_local_relay_port);
        if (bind(listen_sock6, (struct sockaddr*)&addr6, sizeof(addr6)) == SOCKET_ERROR ||
            listen(listen_sock6, SOMAXCONN) == SOCKET_ERROR)
        {
            log_message("IPv6 listen failed (%d)", WSAGetLastError());
            closesocket(listen_sock6);
            listen_sock6 = INVALID_SOCKET;
        }
        else
        {
            log_message("Local proxy IPv6 listening on [::]:%d", g_local_relay_port);
        }
    }

    log_message("Local proxy listening on port %d", g_local_relay_port);

    while (running)
    {
        fd_set read_fds;
        FD_ZERO(&read_fds);
        FD_SET(listen_sock, &read_fds);
        if (listen_sock6 != INVALID_SOCKET)
            FD_SET(listen_sock6, &read_fds);
        struct timeval timeout = {1, 0};

        if (select(0, &read_fds, NULL, NULL, &timeout) <= 0)
            continue;

        if (FD_ISSET(listen_sock, &read_fds))
        {
            struct sockaddr_in client_addr;
            int addr_len = sizeof(client_addr);
            SOCKET client_sock = accept(listen_sock, (struct sockaddr *)&client_addr, &addr_len);

            if (client_sock != INVALID_SOCKET)
            {
                CONNECTION_CONFIG *conn_config = (CONNECTION_CONFIG *)calloc(1, sizeof(CONNECTION_CONFIG));
                if (conn_config != NULL)
                {
                    conn_config->client_socket = client_sock;
                    conn_config->client_port = ntohs(client_addr.sin_port);
                    conn_config->is_ipv6 = FALSE;

                    UINT16 client_port = conn_config->client_port;
                    if (get_tcp_connection_config(client_port, FALSE, conn_config) &&
                        relay_peer_ok_v4(client_addr.sin_addr.s_addr, conn_config->orig_dest_ip))
                    {
                        InterlockedIncrement(&g_handler_threads);
                        HANDLE conn_thread = CreateThread(NULL, 1, connection_handler, (LPVOID)conn_config, 0, NULL);
                        if (conn_thread != NULL) { CloseHandle(conn_thread); }
                        else
                        {
                            InterlockedDecrement(&g_handler_threads);
                            closesocket(client_sock);
                            finish_tcp_relay(client_port, FALSE, conn_config->mapping_id);
                            free(conn_config);
                        }
                    }
                    else { closesocket(client_sock); free(conn_config); }
                }
                else { closesocket(client_sock); }
            }
        }

        if (listen_sock6 != INVALID_SOCKET && FD_ISSET(listen_sock6, &read_fds))
        {
            struct sockaddr_in6 client_addr6;
            int addr_len6 = sizeof(client_addr6);
            SOCKET client_sock6 = accept(listen_sock6, (struct sockaddr*)&client_addr6, &addr_len6);

            if (client_sock6 != INVALID_SOCKET)
            {
                CONNECTION_CONFIG *conn_config = (CONNECTION_CONFIG *)calloc(1, sizeof(CONNECTION_CONFIG));
                if (conn_config != NULL)
                {
                    conn_config->client_socket = client_sock6;
                    conn_config->client_port = ntohs(client_addr6.sin6_port);
                    conn_config->is_ipv6 = TRUE;

                    UINT16 client_port = conn_config->client_port;
                    if (get_tcp_connection_config(client_port, TRUE, conn_config) &&
                        relay_peer_ok_v6(&client_addr6.sin6_addr, conn_config->orig_dest_ip6))
                    {
                        InterlockedIncrement(&g_handler_threads);
                        HANDLE conn_thread = CreateThread(NULL, 1, connection_handler, (LPVOID)conn_config, 0, NULL);
                        if (conn_thread != NULL) { CloseHandle(conn_thread); }
                        else
                        {
                            InterlockedDecrement(&g_handler_threads);
                            closesocket(client_sock6);
                            finish_tcp_relay(client_port, TRUE, conn_config->mapping_id);
                            free(conn_config);
                        }
                    }
                    else { closesocket(client_sock6); free(conn_config); }
                }
                else { closesocket(client_sock6); }
            }
        }
    }

    closesocket(listen_sock);
    if (listen_sock6 != INVALID_SOCKET) closesocket(listen_sock6);
    WSACleanup();
    return 0;
}

// Abortive close (RST) for the app-side socket when the upstream handshake fails. The relay
// has already completed the TCP handshake with the app, so a plain close() looks like a
// normal connection that ended with no data; an RST tells the app the connection failed
// right now, so it errors out (or retries another address) instead of waiting.
static void reset_close(SOCKET s)
{
    struct linger lg = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char*)&lg, sizeof(lg));
    closesocket(s);
}

static DWORD WINAPI connection_handler_impl(LPVOID arg);

// Every handshake thread is counted from the moment it is created until it returns, so that
// ProxyBridge_Stop() can wait for all of them. A thread still running inside the DLL when the DLL
// is unloaded (the service reloads the engine for every GUI connection) crashes the process.
DWORD WINAPI connection_handler(LPVOID arg)
{
    DWORD r = connection_handler_impl(arg);
    InterlockedDecrement(&g_handler_threads);
    return r;
}

static DWORD WINAPI connection_handler_impl(LPVOID arg)
{
    CONNECTION_CONFIG *config = (CONNECTION_CONFIG *)arg;
    SOCKET client_sock = config->client_socket;
    UINT16 client_port = config->client_port;
    UINT32 mapping_id = config->mapping_id;
    UINT32 dest_ip = config->orig_dest_ip;
    UINT16 dest_port = config->orig_dest_port;
    UINT32 proxy_config_id = config->proxy_config_id;
    BOOL is_ipv6 = config->is_ipv6;
    UINT8 dest_ip6[16];
    if (is_ipv6) memcpy(dest_ip6, config->orig_dest_ip6, 16);
    FLOW_META meta;
    ZeroMemory(&meta, sizeof(meta));
    meta.pid = config->pid; meta.proxy_id = proxy_config_id; meta.rule_id = config->rule_id; meta.port = dest_port; meta.v6 = is_ipv6;
    meta.client_port = client_port; meta.mapping_id = mapping_id;
    if (is_ipv6) memcpy(meta.dest, dest_ip6, 16); else memcpy(meta.dest, &dest_ip, 4);

    free(config);

    if (!mark_tcp_relay_active(client_port, is_ipv6, mapping_id))
    {
        closesocket(client_sock);
        return 0;
    }

    SOCKET socks_sock = INVALID_SOCKET;
    if (!running) goto cleanup;

    // Look up the proxy config for this connection
    PROXY_CONFIG *proxy = find_proxy_config(proxy_config_id);
    PROXY_CONFIG *hops[MAX_CHAIN_HOPS];     // a plain proxy is one hop, a chain (issue #202) is 2 to 6
    int nhops = proxy ? proxy_route(proxy, hops) : 0;
    if (nhops == 0)
    {
        log_message("[RELAY] No usable proxy (id=%u) - dropping connection", proxy_config_id);
        goto cleanup;
    }
    // Keep the chosen route stable across blocking I/O (a config may be edited or removed).
    PROXY_CONFIG route[MAX_CHAIN_HOPS];
    for (int i = 0; i < nhops; i++)
    {
        route[i] = *hops[i];
        hops[i] = &route[i];
        if (!route[i].resolved_ip) goto cleanup;
    }
    proxy = hops[0];

    socks_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socks_sock == INVALID_SOCKET) goto cleanup;
    int sockbuf = g_active_relays < 1024 ? 4194304 : 1048576;
    configure_tcp_socket(socks_sock, sockbuf, TCP_HANDSHAKE_TIMEOUT_MS);
    configure_tcp_socket(client_sock, sockbuf, TCP_HANDSHAKE_TIMEOUT_MS);

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = proxy->resolved_ip;
    addr.sin_port = htons(proxy->port);
    if (connect_with_timeout(socks_sock, (struct sockaddr *)&addr, sizeof(addr), TCP_PROXY_CONNECT_TIMEOUT_MS) == SOCKET_ERROR)
    {
        log_message("[RELAY] Proxy connect failed %s:%d (error=%d)", proxy->host, proxy->port, WSAGetLastError());
        goto cleanup;
    }
    if (!running) goto cleanup;

    ULONGLONG deadline = tcp_handshake_deadline();
    int handshake_result = -1;
    // Chain: tunnel hop after hop over the same socket. Hop i is asked to connect to hop i+1, and only the
    // last hop is told the real destination below. Any failure drops the connection, nothing goes around a hop.
    int failed_hop = 0;
    if (chain_tunnel(socks_sock, hops, nhops, &failed_hop, deadline) != 0)
    {
        log_message("[RELAY] Chain: proxy %d (%s:%u) could not reach proxy %d (%s:%u) - dropping connection",
                    failed_hop, hops[failed_hop - 1]->host, (unsigned)hops[failed_hop - 1]->port,
                    failed_hop + 1, hops[failed_hop]->host, (unsigned)hops[failed_hop]->port);
        goto handshake_failed;
    }
    proxy = hops[nhops - 1];                // the last hop connects to the real destination

    if (proxy->type == PROXY_TYPE_SOCKS5)
    {
        char cached_domain[256];
        // Per-config: only hand the hostname to the proxy (socks5h) when this config
        // opts in; otherwise send the locally-resolved IP (socks5).
        if (is_ipv6)
        {
            if (proxy->send_domain_to_proxy && dns_cache_lookup_v6(dest_ip6, cached_domain, sizeof(cached_domain)))
                handshake_result = socks5_connect_domain(socks_sock, cached_domain, dest_port, proxy, deadline);
            else
                handshake_result = socks5_connect_v6(socks_sock, dest_ip6, dest_port, proxy, deadline);
        }
        else
        {
            if (proxy->send_domain_to_proxy && dns_cache_lookup(dest_ip, cached_domain, sizeof(cached_domain)))
                handshake_result = socks5_connect_domain(socks_sock, cached_domain, dest_port, proxy, deadline);
            else
                handshake_result = socks5_connect(socks_sock, dest_ip, dest_port, proxy, deadline);
        }
    }
    else if (proxy->type == PROXY_TYPE_HTTP)
    {
        handshake_result = is_ipv6
            ? http_connect_v6(socks_sock, dest_ip6, dest_port, proxy, deadline)
            : http_connect(socks_sock, dest_ip, dest_port, proxy, deadline);
    }

    if (handshake_result != 0)
    {
        log_message("[RELAY] Proxy handshake failed %s:%d", proxy->host, proxy->port);
        goto handshake_failed;
    }
    if (!running) goto cleanup;

    // Disable timeout for data transfer phase
    DWORD zero_timeout = 0;
    setsockopt(socks_sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&zero_timeout, sizeof(zero_timeout));
    setsockopt(socks_sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&zero_timeout, sizeof(zero_timeout));
    setsockopt(client_sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&zero_timeout, sizeof(zero_timeout));
    setsockopt(client_sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&zero_timeout, sizeof(zero_timeout));

    struct tcp_keepalive keepalive_settings = { 1, 300000, 1000 };
    DWORD bytes_returned = 0;
    WSAIoctl(socks_sock, SIO_KEEPALIVE_VALS, &keepalive_settings, sizeof(keepalive_settings), NULL, 0, &bytes_returned, NULL, NULL);
    WSAIoctl(client_sock, SIO_KEEPALIVE_VALS, &keepalive_settings, sizeof(keepalive_settings), NULL, 0, &bytes_returned, NULL, NULL);

    // Preferred path: hand both sockets to the IOCP pool (no per-connection threads).
    if (relay_start(client_sock, socks_sock, &meta))
        return 0;
    if (!running) goto cleanup;

    transfer_handler(client_sock, socks_sock);
    goto cleanup;

handshake_failed:
    reset_close(client_sock);
    client_sock = INVALID_SOCKET;
cleanup:
    if (client_sock != INVALID_SOCKET) closesocket(client_sock);
    if (socks_sock != INVALID_SOCKET) closesocket(socks_sock);
    finish_tcp_relay(client_port, is_ipv6, mapping_id);
    return 0;
}

// If IOCP is unavailable, keep the blocking sockets reachable by Stop. The
// handler owns both sockets until the upload thread and the download loop end.
typedef struct BLOCKING_RELAY {
    SOCKET from, to;
    struct BLOCKING_RELAY *next;
} BLOCKING_RELAY;
static SRWLOCK g_blocking_lock = SRWLOCK_INIT;
static BLOCKING_RELAY *g_blocking_head;

static DWORD WINAPI one_way_relay(LPVOID arg)
{
    BLOCKING_RELAY *dir = (BLOCKING_RELAY *)arg;
    char *buf = (char *)malloc(131072);  // 128 KB per-direction buffer
    if (buf)
    {
        int len;
        while (running && (len = recv(dir->from, buf, 131072, 0)) > 0)
        {
            if (send_all(dir->to, buf, len) == SOCKET_ERROR)
                break;
        }
        free(buf);
    }

    // Signal the sibling relay to stop by shutting down both sockets.
    // shutdown() is safe to call from any thread; it just drains/resets the
    // socket without closing the handle, so the other thread's recv() returns 0.
    shutdown(dir->from, SD_BOTH);
    shutdown(dir->to, SD_BOTH);
    return 0;
}

static void transfer_handler(SOCKET client, SOCKET proxy)
{
    BLOCKING_RELAY up = { client, proxy, NULL }, down = { proxy, client, NULL };
    AcquireSRWLockExclusive(&g_blocking_lock);
    if (!running)
    {
        ReleaseSRWLockExclusive(&g_blocking_lock);
        return;
    }
    up.next = g_blocking_head;
    g_blocking_head = &up;
    ReleaseSRWLockExclusive(&g_blocking_lock);

    HANDLE upload = CreateThread(NULL, 0, one_way_relay, &up, 0, NULL);
    if (upload)
    {
        one_way_relay(&down);
        WaitForSingleObject(upload, INFINITE);
        CloseHandle(upload);
    }

    AcquireSRWLockExclusive(&g_blocking_lock);
    BLOCKING_RELAY **p = &g_blocking_head;
    while (*p != &up) p = &(*p)->next;
    *p = up.next;
    ReleaseSRWLockExclusive(&g_blocking_lock);
}

// Called after the listener exits. No new handlers can start. The remaining
// handshakes have bounded connect and route deadlines, even for six hops.
void relay_stop_handlers(void)
{
    AcquireSRWLockExclusive(&g_blocking_lock);
    for (BLOCKING_RELAY *p = g_blocking_head; p; p = p->next)
    {
        shutdown(p->from, SD_BOTH);
        shutdown(p->to, SD_BOTH);
    }
    ReleaseSRWLockExclusive(&g_blocking_lock);
    while (g_handler_threads > 0) Sleep(10);
}

// ============================================================================================
// IOCP relay pool
//
// The data-transfer stage used to run two blocking threads (upload + download) and two 128 KB
// buffers for every proxied connection. A BitTorrent-style workload with a thousand peers meant
// 2,000+ threads, ~350 KB and ~9 handles per connection (issue #213: "over 1000 threads, machine
// sluggish despite low CPU"). Here a fixed pool of worker threads drives overlapped WSARecv /
// WSASend through an I/O completion port, so thread count no longer grows with connections.
//
// Memory also tracks *active* transfers, not open connections: an idle direction waits with a
// zero-byte receive (completes when data or a close is pending) and holds no buffer. When data
// arrives it takes a 64 KB buffer from a shared pool, reads, sends, and goes back to waiting
// unless the stream is still busy (then it keeps the buffer for the next read). Shrinking the
// per-connection buffer instead made fast transfers slow under load (measured), so buffers stay
// full size and only busy directions own one.
//
// Semantics are unchanged: each direction copies recv -> send; when either direction ends (EOF
// or error) both sockets are shut down and closed once both directions have drained.
// The blocking one_way_relay/transfer_handler path stays as the fallback if the pool cannot start.
// ============================================================================================
#define RELAY_BUF_SIZE   65536
#define RELAY_POOL_KEEP  256            // free buffers kept for reuse; more are freed

enum { RS_START = 0, RS_WAIT, RS_READ, RS_SEND };

typedef struct RELAY_CONN RELAY_CONN;
typedef struct {
    OVERLAPPED  ov;          // must stay first: the completion hands back &ov
    RELAY_CONN *rc;
    SOCKET      src, dst;
    char       *buf;         // NULL while waiting
    DWORD       len, off;
    int         state;
    volatile LONG64 bytes;   // payload bytes this direction has delivered (read by the live connections view)
} RELAY_DIR;
struct RELAY_CONN {
    SOCKET        s[2];
    RELAY_DIR     dir[2];
    volatile LONG refs;      // directions still alive
    volatile LONG closing;
    RELAY_CONN   *prev, *next;
    UINT64        id;        // live connections view
    ULONGLONG     start;
    FLOW_META     meta;
};

volatile LONG g_active_relays = 0;
static volatile LONG64   g_flow_seq = 0;
static HANDLE            g_iocp = NULL;
static HANDLE            g_relay_workers[16];
static int               g_relay_nworkers = 0;
static CRITICAL_SECTION  g_relay_lock;
static BOOL              g_relay_lock_ready = FALSE;
static RELAY_CONN       *g_relay_head = NULL;
static char             *g_relay_pool[RELAY_POOL_KEEP];
static int               g_relay_pool_n = 0;       // guarded by g_relay_lock

static char *relay_buf_get(void)
{
    char *b = NULL;
    EnterCriticalSection(&g_relay_lock);
    if (g_relay_pool_n > 0) b = g_relay_pool[--g_relay_pool_n];
    LeaveCriticalSection(&g_relay_lock);
    return b ? b : (char *)malloc(RELAY_BUF_SIZE);
}

static void relay_buf_put(char *b)
{
    if (b == NULL) return;
    EnterCriticalSection(&g_relay_lock);
    if (g_relay_pool_n < RELAY_POOL_KEEP) { g_relay_pool[g_relay_pool_n++] = b; b = NULL; }
    LeaveCriticalSection(&g_relay_lock);
    free(b);
}

static void relay_abort(RELAY_CONN *rc)
{
    if (InterlockedCompareExchange(&rc->closing, 1, 0) == 0)
    {
        shutdown(rc->s[0], SD_BOTH);
        shutdown(rc->s[1], SD_BOTH);
        CancelIoEx((HANDLE)rc->s[0], NULL);      // completes the sibling's pending recv/send with an error
        CancelIoEx((HANDLE)rc->s[1], NULL);
    }
}

static void relay_release(RELAY_CONN *rc)
{
    if (InterlockedDecrement(&rc->refs) != 0) return;
    EnterCriticalSection(&g_relay_lock);
    if (rc->prev) rc->prev->next = rc->next; else g_relay_head = rc->next;
    if (rc->next) rc->next->prev = rc->prev;
    LeaveCriticalSection(&g_relay_lock);
    closesocket(rc->s[0]);
    closesocket(rc->s[1]);
    // The last IOCP direction starts a close grace period. The kernel can still
    // send queued segments after closesocket returns, and those need the mapping.
    if (rc->meta.mapping_id != 0)
        finish_tcp_relay(rc->meta.client_port, rc->meta.v6, rc->meta.mapping_id);
    relay_buf_put(rc->dir[0].buf);
    relay_buf_put(rc->dir[1].buf);
    free(rc);
    InterlockedDecrement(&g_active_relays);
}

static void relay_dir_end(RELAY_DIR *d)
{
    RELAY_CONN *rc = d->rc;
    relay_abort(rc);
    relay_release(rc);
}

static BOOL relay_io_ok(int rc_, int err) { return !(rc_ == SOCKET_ERROR && err != WSA_IO_PENDING); }

// Idle: give the buffer back and wait for readability with a zero-byte receive.
static BOOL relay_post_wait(RELAY_DIR *d)
{
    relay_buf_put(d->buf); d->buf = NULL;
    static char dummy;
    WSABUF wb; wb.len = 0; wb.buf = &dummy;
    DWORD flags = 0;
    ZeroMemory(&d->ov, sizeof(d->ov));
    d->state = RS_WAIT;
    int r = WSARecv(d->src, &wb, 1, NULL, &flags, &d->ov, NULL);
    return relay_io_ok(r, r == SOCKET_ERROR ? WSAGetLastError() : 0);
}

// Data is (or was) available: read it into the direction's buffer.
static BOOL relay_post_read(RELAY_DIR *d)
{
    if (d->buf == NULL && (d->buf = relay_buf_get()) == NULL) return FALSE;
    WSABUF wb; wb.len = RELAY_BUF_SIZE; wb.buf = d->buf;
    DWORD flags = 0;
    ZeroMemory(&d->ov, sizeof(d->ov));
    d->state = RS_READ;
    int r = WSARecv(d->src, &wb, 1, NULL, &flags, &d->ov, NULL);
    return relay_io_ok(r, r == SOCKET_ERROR ? WSAGetLastError() : 0);
}

static BOOL relay_post_send(RELAY_DIR *d)
{
    WSABUF wb; wb.len = d->len - d->off; wb.buf = d->buf + d->off;
    ZeroMemory(&d->ov, sizeof(d->ov));
    d->state = RS_SEND;
    int r = WSASend(d->dst, &wb, 1, NULL, 0, &d->ov, NULL);
    return relay_io_ok(r, r == SOCKET_ERROR ? WSAGetLastError() : 0);
}

static DWORD WINAPI relay_worker(LPVOID arg)
{
    (void)arg;
    for (;;)
    {
        DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(g_iocp, &n, &key, &ov, INFINITE);
        if (ov == NULL) break;                         // exit signal (or the port itself failed)
        RELAY_DIR *d = (RELAY_DIR *)ov;
        if (!ok || d->rc->closing) { relay_dir_end(d); continue; }  // includes queued starts during Stop
        BOOL posted = TRUE;
        switch (d->state)
        {
        case RS_START:                                 // handoff from the short-lived handshake thread
            posted = relay_post_wait(d);
            break;
        case RS_WAIT:                                  // data or a close is pending: read it for real
            posted = relay_post_read(d);
            break;
        case RS_READ:
            if (n == 0) { relay_dir_end(d); continue; }   // EOF
            d->len = n; d->off = 0;
            posted = relay_post_send(d);
            break;
        default:                                       // RS_SEND
            if (n == 0) { relay_dir_end(d); continue; }
            InterlockedExchangeAdd64(&d->bytes, (LONG64)n);
            d->off += n;
            if (d->off < d->len) posted = relay_post_send(d);
            else if (d->len < RELAY_BUF_SIZE / 4) posted = relay_post_wait(d);   // lightly used: drop the buffer
            else posted = relay_post_read(d);                                    // streaming: keep it
            break;
        }
        if (!posted) relay_dir_end(d);
    }
    return 0;
}

BOOL relay_pool_start(void)
{
    if (g_iocp != NULL) return TRUE;
    if (!g_relay_lock_ready) { InitializeCriticalSection(&g_relay_lock); g_relay_lock_ready = TRUE; }
    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (g_iocp == NULL) return FALSE;
    SYSTEM_INFO si; GetSystemInfo(&si);
    int n = (int)si.dwNumberOfProcessors / 2;
    if (n < 2) n = 2;
    if (n > 8) n = 8;
    g_relay_nworkers = 0;
    for (int i = 0; i < n; i++)
    {
        g_relay_workers[g_relay_nworkers] = CreateThread(NULL, 0, relay_worker, NULL, 0, NULL);
        if (g_relay_workers[g_relay_nworkers] != NULL) g_relay_nworkers++;
    }
    if (g_relay_nworkers == 0) { CloseHandle(g_iocp); g_iocp = NULL; return FALSE; }
    return TRUE;
}

void relay_pool_stop(void)
{
    if (g_iocp == NULL) return;
    EnterCriticalSection(&g_relay_lock);
    for (RELAY_CONN *rc = g_relay_head; rc != NULL; rc = rc->next) relay_abort(rc);
    LeaveCriticalSection(&g_relay_lock);
    // The last completion owns the sockets and the TCP mapping. Never send
    // worker exit packets while an aborted direction is still in the queue.
    while (g_active_relays > 0) Sleep(10);
    for (int i = 0; i < g_relay_nworkers; i++) PostQueuedCompletionStatus(g_iocp, 0, 0, NULL);
    WaitForMultipleObjects(g_relay_nworkers, g_relay_workers, TRUE, INFINITE);
    for (int i = 0; i < g_relay_nworkers; i++) CloseHandle(g_relay_workers[i]);
    g_relay_nworkers = 0;
    CloseHandle(g_iocp);
    g_iocp = NULL;
    EnterCriticalSection(&g_relay_lock);
    while (g_relay_pool_n > 0) free(g_relay_pool[--g_relay_pool_n]);
    LeaveCriticalSection(&g_relay_lock);
}

// Takes over both (already handshaken) sockets. Returns FALSE if the pool is unavailable; the
// caller then falls back to the blocking relay and still owns the sockets.
BOOL relay_start(SOCKET client, SOCKET proxy, const FLOW_META *meta)
{
    if (g_iocp == NULL || !running) return FALSE;

    RELAY_CONN *rc = (RELAY_CONN *)calloc(1, sizeof(*rc));
    if (rc == NULL) return FALSE;
    if (CreateIoCompletionPort((HANDLE)client, g_iocp, 0, 0) != g_iocp ||
        CreateIoCompletionPort((HANDLE)proxy,  g_iocp, 0, 0) != g_iocp)
    {
        free(rc);
        return FALSE;
    }
    rc->s[0] = client; rc->s[1] = proxy;
    rc->refs = 2;
    rc->id = (UINT64)InterlockedIncrement64(&g_flow_seq);
    rc->start = GetTickCount64();
    if (meta != NULL) rc->meta = *meta;
    rc->dir[0].rc = rc; rc->dir[0].src = client; rc->dir[0].dst = proxy;    // upload
    rc->dir[1].rc = rc; rc->dir[1].src = proxy;  rc->dir[1].dst = client;   // download

    EnterCriticalSection(&g_relay_lock);
    rc->next = g_relay_head;
    if (g_relay_head) g_relay_head->prev = rc;
    g_relay_head = rc;
    LeaveCriticalSection(&g_relay_lock);
    InterlockedIncrement(&g_active_relays);

    // Winsock can cancel a pending receive when the issuing thread exits. Let
    // the long-lived workers issue the first receive as well as subsequent I/O.
    for (int i = 0; i < 2; i++)
    {
        RELAY_DIR *d = &rc->dir[i];
        d->state = RS_START;
        if (!PostQueuedCompletionStatus(g_iocp, 0, 0, &d->ov)) relay_dir_end(d);
    }
    return TRUE;
}

// Live proxied TCP connections for the live connections view: raw fields copied under the relay list lock (a few
// hundred nanoseconds per entry), newest first. Names and hosts are resolved by the caller after the lock is released.
UINT32 relay_flows_snapshot(PB_FLOW *out, UINT32 max)
{
    UINT32 n = 0;
    if (!g_relay_lock_ready || out == NULL) return 0;
    ULONGLONG now = GetTickCount64();
    EnterCriticalSection(&g_relay_lock);
    for (RELAY_CONN *rc = g_relay_head; rc != NULL && n < max; rc = rc->next)
    {
        if (rc->closing) continue;                       // being torn down
        PB_FLOW *f = &out[n++];
        ZeroMemory(f, sizeof(*f));
        f->id = rc->id;
        f->pid = rc->meta.pid;
        f->proxy_config_id = rc->meta.proxy_id;
        f->rule_id = rc->meta.rule_id;
        ULONGLONG age = now - rc->start;
        f->age_ms = age > 0xFFFFFFFEull ? 0xFFFFFFFEu : (UINT32)age;
        f->sent = (UINT64)rc->dir[0].bytes;              // client -> proxy
        f->received = (UINT64)rc->dir[1].bytes;          // proxy -> client
        f->port = rc->meta.port;
        f->is_ipv6 = rc->meta.v6 ? 1 : 0;
        memcpy(f->dest, rc->meta.dest, 16);
    }
    LeaveCriticalSection(&g_relay_lock);
    return n;
}
