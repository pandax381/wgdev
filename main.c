#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netdb.h>
#include <arpa/inet.h>

#include <openssl/evp.h>

#include "wg.h"
#include "util.h"

static int
load_key_file(const char *path, uint8_t *key)
{
    FILE *fp;
    char buf[256];
    int len;

    fp = fopen(path, "r");
    if (!fp) {
        perror(path);
        return -1;
    }
    if (!fgets(buf, sizeof(buf), fp)) {
        fprintf(stderr, "failed to read key from %s\n", path);
        fclose(fp);
        return -1;
    }
    fclose(fp);

    /* Remove trailing newline */
    size_t slen = strlen(buf);
    while (slen > 0 && (buf[slen - 1] == '\n' || buf[slen - 1] == '\r')) {
        buf[--slen] = '\0';
    }

    /* Base64 decode */
    len = EVP_DecodeBlock(key, (const unsigned char *)buf, (int)slen);
    if (len < WG_KEY_LEN) {
        fprintf(stderr, "invalid key in %s (decoded %d bytes)\n", path, len);
        return -1;
    }
    return 0;
}

static int
create_udp_socket(const char *host, const char *port,
                  struct sockaddr_storage *addr, socklen_t *addr_len)
{
    struct addrinfo hints, *result, *rp;
    int soc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    int err = getaddrinfo(host, port, &hints, &result);
    if (err) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(err));
        return -1;
    }
    for (rp = result; rp != NULL; rp = rp->ai_next) {
        soc = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (soc == -1)
            continue;
        /* UDP: just save the address, no connect needed */
        memcpy(addr, rp->ai_addr, rp->ai_addrlen);
        *addr_len = rp->ai_addrlen;
        freeaddrinfo(result);
        return soc;
    }
    freeaddrinfo(result);
    fprintf(stderr, "Could not create UDP socket\n");
    return -1;
}

static void
usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  --private-key <file>       Client private key file (base64)\n"
        "  --peer-public-key <file>   Peer public key file (base64)\n"
        "  --endpoint <host:port>     Peer endpoint\n"
        "  --tun <name>               TUN device name (default: wgdev0)\n"
        , prog);
}

int
main(int argc, char *argv[])
{
    struct wg_context ctx;
    const char *privkey_file = NULL;
    const char *peer_pubkey_file = NULL;
    const char *endpoint_host = NULL;
    const char *endpoint_port = NULL;
    const char *tun_name = "wgdev0";

    memset(&ctx, 0, sizeof(ctx));
    ctx.udp_fd = -1;
    ctx.tun_fd = -1;

    /* Parse arguments */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--private-key") == 0 && i + 1 < argc) {
            privkey_file = argv[++i];
        } else if (strcmp(argv[i], "--peer-public-key") == 0 && i + 1 < argc) {
            peer_pubkey_file = argv[++i];
        } else if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) {
            i++;
            /* Parse host:port */
            char *ep = strdup(argv[i]);
            char *colon = strrchr(ep, ':');
            if (!colon) {
                fprintf(stderr, "endpoint must be host:port\n");
                free(ep);
                return 1;
            }
            *colon = '\0';
            endpoint_host = strdup(ep);
            endpoint_port = strdup(colon + 1);
            free(ep);
        } else if (strcmp(argv[i], "--tun") == 0 && i + 1 < argc) {
            tun_name = argv[++i];
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    if (!privkey_file || !peer_pubkey_file || !endpoint_host) {
        usage(argv[0]);
        return 1;
    }

    /* Load keys */
    if (load_key_file(privkey_file, ctx.static_private) == -1) {
        return 1;
    }
    fprintf(stderr, "static private key loaded\n");

    /* Derive public key from private key */
    {
        EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL,
                                                          ctx.static_private,
                                                          WG_KEY_LEN);
        if (!pkey) {
            fprintf(stderr, "failed to create EVP_PKEY from private key\n");
            return 1;
        }
        size_t pub_len = WG_KEY_LEN;
        if (EVP_PKEY_get_raw_public_key(pkey, ctx.static_public, &pub_len) <= 0) {
            fprintf(stderr, "failed to derive public key\n");
            EVP_PKEY_free(pkey);
            return 1;
        }
        EVP_PKEY_free(pkey);
    }
    fprintf(stderr, "static public key:\n");
    hexdump(stderr, ctx.static_public, WG_KEY_LEN);

    if (load_key_file(peer_pubkey_file, ctx.peer_static_public) == -1) {
        return 1;
    }
    fprintf(stderr, "peer static public key:\n");
    hexdump(stderr, ctx.peer_static_public, WG_KEY_LEN);

    /* PSK = all zeros (no PSK) */
    memset(ctx.psk, 0, sizeof(ctx.psk));

    /* Create UDP socket */
    ctx.udp_fd = create_udp_socket(endpoint_host, endpoint_port,
                                   &ctx.peer_addr, &ctx.peer_addr_len);
    if (ctx.udp_fd == -1) {
        return 1;
    }
    fprintf(stderr, "UDP socket created (fd=%d)\n", ctx.udp_fd);

    /* Open TUN device */
    ctx.tun_fd = wg_tun_open(tun_name);
    if (ctx.tun_fd == -1) {
        close(ctx.udp_fd);
        return 1;
    }
    fprintf(stderr, "TUN device opened (fd=%d)\n", ctx.tun_fd);

    /* Perform handshake */
    if (wg_handshake(&ctx) == -1) {
        fprintf(stderr, "Handshake failed\n");
        close(ctx.tun_fd);
        close(ctx.udp_fd);
        return 1;
    }

    fprintf(stderr, "\n=== WireGuard tunnel established ===\n");
    fprintf(stderr, "Configure the TUN device and start using the tunnel:\n");
    fprintf(stderr, "  sudo ip addr add 10.0.0.2/24 dev %s\n", tun_name);
    fprintf(stderr, "  sudo ip link set %s up\n", tun_name);
    fprintf(stderr, "  ping 10.0.0.1\n\n");

    /* Event loop: multiplex TUN and UDP */
    uint8_t buf[65536];
    int maxfd = (ctx.tun_fd > ctx.udp_fd) ? ctx.tun_fd : ctx.udp_fd;

    while (1) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(ctx.tun_fd, &fds);
        FD_SET(ctx.udp_fd, &fds);

        int ret = select(maxfd + 1, &fds, NULL, NULL, NULL);
        if (ret < 0) {
            perror("select");
            break;
        }

        if (FD_ISSET(ctx.tun_fd, &fds)) {
            /* TUN -> UDP: encrypt and send */
            ssize_t n = wg_tun_read(ctx.tun_fd, buf, sizeof(buf));
            fprintf(stderr, "TUN read: %zd bytes\n", n);
            if (n > 0) {
                if (wg_encrypt_transport(&ctx, buf, (size_t)n) == -1) {
                    fprintf(stderr, "encrypt_transport failed\n");
                } else {
                    fprintf(stderr, "sent transport data (%zd bytes payload)\n", n);
                }
            }
        }

        if (FD_ISSET(ctx.udp_fd, &fds)) {
            /* UDP -> TUN: decrypt and write */
            struct sockaddr_storage from;
            socklen_t from_len = sizeof(from);
            ssize_t n = recvfrom(ctx.udp_fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &from_len);
            fprintf(stderr, "UDP recv: %zd bytes, type=%d\n", n, n > 0 ? buf[0] : -1);
            if (n > 0) {
                uint8_t msg_type = buf[0];
                if (msg_type == WG_MSG_TRANSPORT) {
                    if (wg_decrypt_transport(&ctx, buf, (size_t)n) == -1) {
                        fprintf(stderr, "decrypt_transport failed\n");
                    } else {
                        fprintf(stderr, "received and decrypted transport data\n");
                    }
                } else {
                    fprintf(stderr, "ignoring message type %d\n", msg_type);
                }
            }
        }
    }

    close(ctx.tun_fd);
    close(ctx.udp_fd);
    return 0;
}
