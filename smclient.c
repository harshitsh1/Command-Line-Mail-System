//
// smclient.c - SimpleMail Client
// Connects to smserver and provides an interactive menu for
// sending mail (SMTP2) and reading/managing mail (SMP).
 

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#define MAX_LINE    514
#define MAX_BODY    65536
#define MAX_RECIP   64
#define MAX_USERNAME 21
#define MAX_PASSWORD 31
#define NONCE_LEN   8

static char g_server_ip[128];
static int  g_port;

//  DJB2 (same as server)  
static unsigned long djb2(const char *str) {
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*str++))
        hash = ((hash << 5) + hash) + c;
    return hash;
}

//  Low-level TCP helpers  
static int connect_to_server(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return -1; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)g_port);

    // try numeric first, then DNS 
    if (inet_pton(AF_INET, g_server_ip, &addr.sin_addr) <= 0) {
        struct hostent *h = gethostbyname(g_server_ip);
        if (!h) { fprintf(stderr, "Cannot resolve host: %s\n", g_server_ip); close(fd); return -1; }
        memcpy(&addr.sin_addr, h->h_addr_list[0], h->h_length);
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect"); close(fd); return -1;
    }
    return fd;
}

// Line buffer per connection 
typedef struct {
    int  fd;
    char buf[MAX_LINE * 8];
    int  len;
} Conn;

static Conn g_conn;

static void conn_init(int fd) {
    g_conn.fd  = fd;
    g_conn.len = 0;
    memset(g_conn.buf, 0, sizeof(g_conn.buf));
}

// Read one \r\n-terminated line into `out` (without terminator).
 //  Returns 0 on success, -1 on error/EOF. 
static int read_line(char *out, int maxlen) {
    while (1) {
        // scan buffer for \r\n 
        for (int i = 0; i < g_conn.len - 1; i++) {
            if (g_conn.buf[i] == '\r' && g_conn.buf[i+1] == '\n') {
                int copylen = i < maxlen - 1 ? i : maxlen - 1;
                memcpy(out, g_conn.buf, copylen);
                out[copylen] = '\0';
                memmove(g_conn.buf, g_conn.buf + i + 2, g_conn.len - i - 2);
                g_conn.len -= i + 2;
                return 0;
            }
        }
        // need more data 
        if (g_conn.len >= (int)(sizeof(g_conn.buf) - 1)) return -1; // buffer full 
        int n = recv(g_conn.fd, g_conn.buf + g_conn.len,
                     sizeof(g_conn.buf) - g_conn.len - 1, 0);
        if (n <= 0) return -1;
        g_conn.len += n;
        g_conn.buf[g_conn.len] = '\0';
    }
}

// Send a line with \r\n 
static void send_line(const char *msg) {
    char buf[MAX_LINE + 4];
    snprintf(buf, sizeof(buf), "%s\r\n", msg);
    send(g_conn.fd, buf, strlen(buf), 0);
}

//  Input helpers  
static void read_input(const char *prompt, char *out, int maxlen) {
    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(out, maxlen, stdin)) { out[0] = '\0'; return; }
    // strip trailing newline 
    int len = strlen(out);
    while (len > 0 && (out[len-1] == '\n' || out[len-1] == '\r'))
        out[--len] = '\0';
}

//  SEND MAIL (SMTP2)  
static void send_mail(void) {
    int fd = connect_to_server();
    if (fd < 0) { printf("Could not connect to server.\n"); return; }
    conn_init(fd);

    char line[MAX_LINE];

    // read WELCOME 
    if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); close(fd); return; }
    if (strncmp(line, "WELCOME", 7) != 0) { printf("Unexpected greeting: %s\n", line); close(fd); return; }

    // MODE SEND 
    send_line("MODE SEND");
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "OK", 2) != 0) {
        printf("Mode selection failed.\n"); close(fd); return;
    }

    // FROM 
    char from[512];
    read_input("From (your name): ", from, sizeof(from));
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "FROM %s", from);
    send_line(cmd);
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "OK", 2) != 0) {
        printf("Server rejected sender.\n"); close(fd); return;
    }

    // TO - collect recipients 
    char recipients[MAX_RECIP][MAX_USERNAME];
    int nrecip = 0;
    while (1) {
        char recip[MAX_USERNAME];
        read_input("To (recipient username, empty line to finish): ", recip, sizeof(recip));
        if (recip[0] == '\0') {
            if (nrecip == 0) { printf("Please enter at least one recipient.\n"); continue; }
            break;
        }
        snprintf(cmd, sizeof(cmd), "TO %s", recip);
        send_line(cmd);
        if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); close(fd); return; }
        if (strncmp(line, "OK", 2) == 0) {
            printf("-> Recipient '%s' accepted.\n", recip);
            if (nrecip < MAX_RECIP)
                strncpy(recipients[nrecip++], recip, MAX_USERNAME - 1);
        } else {
            // ERR No such user 
            printf("-> Error: user '%s' does not exist on this server.\n", recip);
        }
    }

    // SUB 
    char subject[512];
    read_input("Subject: ", subject, sizeof(subject));
    snprintf(cmd, sizeof(cmd), "SUB %s", subject);
    send_line(cmd);
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "OK", 2) != 0) {
        printf("Server rejected subject.\n"); close(fd); return;
    }

    // BODY 
    send_line("BODY");
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "OK", 2) != 0) {
        printf("Server error: %s\n", line); close(fd); return;
    }
    printf("Body (type '.' on a line by itself to finish):\n");

    while (1) {
        char bline[MAX_LINE];
        read_input("", bline, sizeof(bline));
        if (strcmp(bline, ".") == 0) {
            send_line(".");
            break;
        }
        // byte-stuffing 
        if (bline[0] == '.') {
            char stuffed[MAX_LINE + 2];
            stuffed[0] = '.';
            strncpy(stuffed + 1, bline, MAX_LINE);
            send_line(stuffed);
        } else {
            send_line(bline);
        }
    }

    // read delivery confirmation 
    if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); close(fd); return; }
    if (strncmp(line, "OK Delivered", 12) == 0) {
        // extract N 
        int n = 0;
        sscanf(line, "OK Delivered to %d", &n);
        printf("Mail delivered to %d recipient%s.\n", n, n == 1 ? "" : "s");
    } else {
        printf("Delivery error: %s\n", line);
    }

    send_line("QUIT");
    read_line(line, sizeof(line)); // BYE 
    close(fd);
}

//  CHECK MAILBOX (SMP)  
static void check_mailbox(void) {
    int fd = connect_to_server();
    if (fd < 0) { printf("Could not connect to server.\n"); return; }
    conn_init(fd);

    char line[MAX_LINE];

    // read WELCOME 
    if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); close(fd); return; }

    // MODE RECV 
    send_line("MODE RECV");
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "OK", 2) != 0) {
        printf("Mode selection failed.\n"); close(fd); return;
    }

    // AUTH REQUIRED <nonce> 
    if (read_line(line, sizeof(line)) < 0 || strncmp(line, "AUTH REQUIRED", 13) != 0) {
        printf("Expected AUTH REQUIRED, got: %s\n", line); close(fd); return;
    }
    char nonce[NONCE_LEN + 2] = "";
    if (strlen(line) > 14) strncpy(nonce, line + 14, NONCE_LEN);

    // prompt username/password 
    char username[MAX_USERNAME], password[MAX_PASSWORD];
    int authed = 0;

    while (!authed) {
        read_input("Username: ", username, sizeof(username));
        read_input("Password: ", password, sizeof(password));

        char combined[MAX_PASSWORD + NONCE_LEN + 2];
        snprintf(combined, sizeof(combined), "%s%s", password, nonce);
        unsigned long h = djb2(combined);

        char auth_cmd[MAX_USERNAME + 32];
        snprintf(auth_cmd, sizeof(auth_cmd), "AUTH %s %lu", username, h);
        send_line(auth_cmd);

        if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); close(fd); return; }
        if (strncmp(line, "OK Welcome", 10) == 0) {
            printf("Welcome, %s!\n", username);
            authed = 1;
        } else if (strncmp(line, "ERR Too many", 12) == 0) {
            printf("Too many failed attempts. Connection closed.\n");
            close(fd); return;
        } else {
            printf("Authentication failed. Please try again.\n");
            // server issued a new challenge? No - spec says same nonce.
            //   But we re-read in case server sends a new AUTH REQUIRED: 
            // actually per spec, only 3 attempts, no new nonce 
        }
    }

    // Count messages for header 
    send_line("COUNT");
    if (read_line(line, sizeof(line)) < 0) { close(fd); return; }
    int total = 0;
    sscanf(line, "OK %d", &total);

    while (1) {
        printf("\nMailbox for %s (%d message%s)\n", username, total, total == 1 ? "" : "s");
        printf("1. List all messages\n");
        printf("2. Read a message\n");
        printf("3. Delete a message\n");
        printf("4. Logout\n");
        char choice[8];
        read_input("> ", choice, sizeof(choice));
        int opt = atoi(choice);

        if (opt == 1) {
            // LIST 
            send_line("LIST");
            if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); break; }
            int cnt = 0;
            sscanf(line, "OK %d", &cnt);
            total = cnt;

            if (cnt == 0) {
                printf("No messages.\n");
                read_line(line, sizeof(line)); // dot 
            } else {
                // Print header 
                printf("\n%-6s %-20s %-30s %s\n", "ID", "From", "Subject", "Date");
                printf("%-6s %-20s %-30s %s\n", "---", "----", "-------", "----");
                while (1) {
                    if (read_line(line, sizeof(line)) < 0) break;
                    if (strcmp(line, ".") == 0) break;
                    // parse tab-separated: id \t from \t subject \t date 
                    char *fields[4];
                    char copy[MAX_LINE];
                    strncpy(copy, line, MAX_LINE - 1);
                    copy[MAX_LINE - 1] = '\0';
                    char *tok = strtok(copy, "\t");
                    for (int i = 0; i < 4 && tok; i++, tok = strtok(NULL, "\t"))
                        fields[i] = tok;
                    printf("%-6s %-20s %-30s %s\n",
                           fields[0] ? fields[0] : "",
                           fields[1] ? fields[1] : "",
                           fields[2] ? fields[2] : "",
                           fields[3] ? fields[3] : "");
                }
            }

        } else if (opt == 2) {
            // READ 
            char idstr[16];
            read_input("Enter message ID: ", idstr, sizeof(idstr));
            char rcmd[32];
            snprintf(rcmd, sizeof(rcmd), "READ %s", idstr);
            send_line(rcmd);
            if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); break; }
            if (strncmp(line, "OK", 2) != 0) {
                printf("Error: %s\n", line + 4);
                continue;
            }
            printf("\n");
            while (1) {
                if (read_line(line, sizeof(line)) < 0) break;
                if (strcmp(line, ".") == 0) break;
                // dot-unstuffing 
                if (line[0] == '.' && line[1] != '\0')
                    printf("%s\n", line + 1);
                else
                    printf("%s\n", line);
            }

        } else if (opt == 3) {
            // DELETE 
            char idstr[16];
            read_input("Enter message ID: ", idstr, sizeof(idstr));
            char dcmd[32];
            snprintf(dcmd, sizeof(dcmd), "DELETE %s", idstr);
            send_line(dcmd);
            if (read_line(line, sizeof(line)) < 0) { printf("Server error.\n"); break; }
            if (strncmp(line, "OK", 2) == 0) {
                printf("Message %s deleted.\n", idstr);
                total = total > 0 ? total - 1 : 0;
            } else {
                printf("Error: %s\n", line + 4);
            }

        } else if (opt == 4) {
            send_line("QUIT");
            read_line(line, sizeof(line)); // BYE 
            printf("Logged out.\n");
            break;
        } else {
            printf("Invalid option.\n");
        }
    }

    close(fd);
}

//  Main menu  
int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <server_ip> <port>\n", argv[0]);
        return 1;
    }
    strncpy(g_server_ip, argv[1], sizeof(g_server_ip) - 1);
    g_port = atoi(argv[2]);
    if (g_port <= 0 || g_port > 65535) {
        fprintf(stderr, "Invalid port\n"); return 1;
    }

    printf("Connected to SimpleMail server.\n");

    while (1) {
        printf("\n1. Send a mail\n2. Check my mailbox\n3. Quit\n");
        char choice[8];
        printf("> ");
        fflush(stdout);
        if (!fgets(choice, sizeof(choice), stdin)) break;
        int opt = atoi(choice);
        if (opt == 1)      send_mail();
        else if (opt == 2) check_mailbox();
        else if (opt == 3) { printf("Goodbye.\n"); break; }
        else printf("Invalid option.\n");
    }
    return 0;
}