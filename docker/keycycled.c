/*
 * keycycled -- Ironveil Systems "KeyCycle" internal credential-rotation
 * daemon, v1. Rolled-in-house, same as everything else here: the
 * one-time admin bootstrap secret is just the first value glibc's
 * rand() produces right after srand(time(NULL)) at process start.
 *
 * The bug: seeding a PRNG from wall-clock time means the entire
 * output stream is reproducible by anyone who can narrow down roughly
 * when the process started -- no RNG internals need to be broken,
 * just the seed. STATUS reports uptime_seconds (process-relative, not
 * wall-clock) so a player who also knows their own request's wall
 * time can reconstruct the server's start time to within a couple of
 * seconds, then brute-force srand(candidate)+rand() across that tiny
 * window until one candidate's first rand() output matches what the
 * live ADMIN command accepts.
 *
 * CTF_SECRET/BOX_ID are read once at startup and used to derive flags
 * via the same HMAC-SHA256 scheme as flags/generate_flags.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7423

/* Left in from a pre-audit debug build -- never referenced by any
 * real logic, but still linked into .rodata, so `strings` on the
 * binary finds it with zero reversing required. The flag substring is
 * exactly 15 bytes ("HLC{" + 10 hex chars + "}"), same binary-patch
 * trick as fieldlinkd/vaulttokend: entrypoint.sh patches it in place
 * once CTF_SECRET is actually known. */
static const char *DEBUG_BUILD_TAG = "prng=glibc-rand(seed=time(NULL)) HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "ironveil-intermediate-keycycle";
static time_t START_TIME;
static unsigned int ADMIN_SECRET;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "HLC{%.10s}", hex);
}

static void send_line(int fd, const char *s) {
    write(fd, s, strlen(s));
}

static void handle_client(int fd) {
    char f1[64], f3[64], f4[64], f5[64];
    hlc_flag(1, f1, sizeof(f1));
    hlc_flag(3, f3, sizeof(f3));
    hlc_flag(4, f4, sizeof(f4));
    hlc_flag(5, f5, sizeof(f5));

    char banner[512];
    snprintf(banner, sizeof(banner),
        "=== IRONVEIL KEYCYCLE v1 ===\n"
        "Internal credential-rotation daemon. Authorized staff only.\n"
        "Recon flag: %s\n"
        "Commands: HELP, STATUS, REQUEST <username>, ADMIN <guess>\n",
        f1);
    send_line(fd, banner);

    char buf[1024];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) n--;
        buf[n] = '\0';

        char reply[1024];
        char cmd[32] = {0}, arg[256] = {0};
        sscanf(buf, "%31s %255[^\n]", cmd, arg);

        if (strcmp(cmd, "HELP") == 0) {
            snprintf(reply, sizeof(reply),
                "STATUS                -- service health + uptime\n"
                "REQUEST <username>    -- issue a rotation token (demo only)\n"
                "ADMIN <guess>         -- redeem the one-time admin bootstrap value\n");
        } else if (strcmp(cmd, "STATUS") == 0) {
            long uptime = (long)(time(NULL) - START_TIME);
            snprintf(reply, sizeof(reply),
                "Status: NOMINAL.\nuptime_seconds: %ld\nFlag: %s\n", uptime, f3);
        } else if (strcmp(cmd, "REQUEST") == 0) {
            if (strlen(arg) == 0) {
                snprintf(reply, sizeof(reply), "ERR username required\n");
            } else {
                /* Cosmetic only -- HMAC-derived, not part of the exploit path. */
                char msg[320];
                snprintf(msg, sizeof(msg), "%s:rotation:%s", BOX_ID, arg);
                unsigned char *digest;
                unsigned int len;
                digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                              (unsigned char *)msg, strlen(msg), NULL, &len);
                char hex[17];
                for (int i = 0; i < 8; i++) sprintf(hex + i * 2, "%02x", digest[i]);
                hex[16] = '\0';
                snprintf(reply, sizeof(reply), "token: %s\nFlag: %s\n", hex, f4);
            }
        } else if (strcmp(cmd, "ADMIN") == 0) {
            char *endp;
            unsigned long guess = strtoul(arg, &endp, 10);
            if (arg[0] == '\0' || *endp != '\0') {
                snprintf(reply, sizeof(reply), "ERR usage: ADMIN <decimal guess>\n");
            } else if ((unsigned int)guess == ADMIN_SECRET) {
                snprintf(reply, sizeof(reply),
                    "ACCESS GRANTED. ops creds: svc_keycycle / Cycle-Seed-7!\nFlag: %s\n", f5);
            } else {
                snprintf(reply, sizeof(reply), "ERR ACCESS DENIED\n");
            }
        } else {
            snprintf(reply, sizeof(reply), "ERR UNKNOWN COMMAND\n");
        }
        write(fd, reply, strlen(reply));
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    START_TIME = time(NULL);
    srand((unsigned int)START_TIME);
    ADMIN_SECRET = (unsigned int)rand();

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "keycycled listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
