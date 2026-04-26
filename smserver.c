
// smserver.c - SimpleMail Server
// Implements SMTP2 (sending) and SMP (retrieval) protocols over TCP.
//  Handles multiple clients concurrently using select().


#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdarg.h>

// Constants
#define MAX_USERS        256
#define MAX_CLIENTS      64
#define MAX_USERNAME     21
#define MAX_PASSWORD     31
#define MAX_LINE         514      // 512 + possible \r\n overshoot
#define MAX_BODY         65536
#define MAX_RECIPIENTS   64
#define NONCE_LEN        8
#define AUTH_ATTEMPTS    3
#define MODE_TIMEOUT     30       // seconds

//  User registry 
typedef struct {
    char name[MAX_USERNAME];
    char pass[MAX_PASSWORD];
} User;

static User users[MAX_USERS];
static int  num_users = 0;

//  Per-client state 
typedef enum {
    INIT,          // just connected, waiting for MODE
    SMTP_FROM,     // SMTP2: expecting FROM
    SMTP_TO,       // SMTP2: expecting TO/SUB (after ≥1 FROM)
    SMTP_SUB,      // SMTP2: expecting SUB
    SMTP_BODY_CMD, // SMTP2: expecting BODY command
    SMTP_BODY_DATA,// SMTP2: reading body lines
    SMP_AUTH,      // SMP:   expecting AUTH
    SMP_CMD,       // SMP:   authenticated, normal commands
} State;

typedef struct {
    int   fd;
    char  addr[INET_ADDRSTRLEN];
    int   port;
    State state;

    // line-assembly buffer
    char  buf[MAX_LINE * 4];
    int   buflen;

    // SMTP2 session data
    char  from_name[512];
    char  recipients[MAX_RECIPIENTS][MAX_USERNAME];
    int   num_recipients;
    char  subject[512];
    char  body[MAX_BODY + 1];
    int   body_len;

    // SMP session data
    char  nonce[NONCE_LEN + 1];
    int   auth_attempts;
    char  authed_user[MAX_USERNAME]; // empty if not authed

    // mode timeout
    time_t connect_time;
} Client;

static Client clients[MAX_CLIENTS];
static int    num_clients = 0;

//  Logging 
static void log_msg(const char *fmt, ...) {
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);
    printf("[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

//  DJB2 hash 
static unsigned long djb2(const char *str) {
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*str++))
        hash = ((hash << 5) + hash) + c;
    return hash;
}

//  Utility 
static void str_tolower(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

// trim trailing \r\n
static void trim_crlf(char *s) {
    int len = strlen(s);
    while (len > 0 && (s[len-1] == '\r' || s[len-1] == '\n'))
        s[--len] = '\0';
}

// send a line with \r\n
static void send_line(int fd, const char *msg) {
    char buf[MAX_LINE + 4];
    snprintf(buf, sizeof(buf), "%s\r\n", msg);
    send(fd, buf, strlen(buf), 0);
}

// find user index (case-insensitive), -1 if not found
static int find_user(const char *name) {
    char lower[MAX_USERNAME];
    strncpy(lower, name, MAX_USERNAME - 1);
    lower[MAX_USERNAME - 1] = '\0';
    str_tolower(lower);
    for (int i = 0; i < num_users; i++)
        if (strcmp(users[i].name, lower) == 0)
            return i;
    return -1;
}

// current timestamp string
static void now_str(char *buf, int len) {
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", tm);
}

//  Random nonce 
static void gen_nonce(char *out) {
    static const char chars[] = "abcdefghijklmnopqrstuvwxyz"
                                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                 "0123456789";
    for (int i = 0; i < NONCE_LEN; i++)
        out[i] = chars[rand() % (sizeof(chars) - 1)];
    out[NONCE_LEN] = '\0';
}

//  Mailbox helpers 
static void ensure_mailbox_dir(const char *username) {
    char path[256];
    mkdir("mailboxes", 0755);
    snprintf(path, sizeof(path), "mailboxes/%s", username);
    mkdir(path, 0755);
}

// Returns the next available mail ID for a user
static int next_mail_id(const char *username) {
    char path[256];
    snprintf(path, sizeof(path), "mailboxes/%s", username);
    DIR *d = opendir(path);
    if (!d) return 1;
    int max = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        int id = atoi(ent->d_name);
        if (id > max) max = id;
    }
    clodedir(d)
    return max + 1;
}
       
// Store a mail to a user's mailbox. Returns assigned ID.
static int store_mail(const char *username, const char *from,
                      const char *to_list, const char *subject,
                      const char *body, const char *date) {
    ensure_mailbox_dir(username);
    int id = next_mail_id(username);
    char path[256];
    snprintf(path, sizeof(path), "mailboxes/%s/%d.txt", username, id);
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\n---\r\n%s",
            from, to_list, subject, date, body);
    fclose(f);
    return id;
}

// Count mails in a mailbox
static int count_mails(const char *username) {
    char path[256];
    snprintf(path, sizeof(path), "mailboxes/%s", username);
    DIR *d = opendir(path);
    if (!d) return 0;
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL)
        if (atoi(ent->d_name) > 0) count++;
    closedir(d);
    return count;
}

//  Client management 
static Client *new_client(int fd, struct sockaddr_in *addr) {
    if (num_clients >= MAX_CLIENTS) return NULL;
    Client *c = &clients[num_clients++];
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    inet_ntop(AF_INET, &addr->sin_addr, c->addr, sizeof(c->addr));
    c->port = ntohs(addr->sin_port);
    c->state = INIT;
    c->connect_time = time(NULL);
    return c;
}

static void remove_client(int idx) {
    close(clients[idx].fd);
    log_msg("Client disconnected from %s:%d",
            clients[idx].addr, clients[idx].port);
    clients[idx] = clients[--num_clients];
}

//  Load user file 
static int load_users(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) { perror("open userfile"); return -1; }
    char line[MAX_USERNAME + MAX_PASSWORD + 4];
    while (fgets(line, sizeof(line), f)) {
        trim_crlf(line);
        if (!*line) continue;
        char *sp = strchr(line, ' ');
        if (!sp) { fprintf(stderr, "Malformed line: %s\n", line); fclose(f); return -1; }
        *sp = '\0';
        char *uname = line, *pass = sp + 1;
        if (!*pass) { fprintf(stderr, "Malformed line (no password)\n"); fclose(f); return -1; }
        if (num_users >= MAX_USERS) { fprintf(stderr, "Too many users\n"); fclose(f); return -1; }
        strncpy(users[num_users].name, uname, MAX_USERNAME - 1);
        str_tolower(users[num_users].name);
        strncpy(users[num_users].pass, pass, MAX_PASSWORD - 1);
        ensure_mailbox_dir(users[num_users].name);
        num_users++;
    }
    fclose(f);
    return 0;
}

//  SMTP2 delivery 
static void smtp_deliver(Client *c) {
    // Build comma-separated recipient list
    char to_list[MAX_RECIPIENTS * MAX_USERNAME + MAX_RECIPIENTS];
    to_list[0] = '\0';
    for (int i = 0; i < c->num_recipients; i++) {
        if (i > 0) strcat(to_list, ", ");
        strcat(to_list, c->recipients[i]);
    }

    char date[32];
    now_str(date, sizeof(date));

    const char *subj = c->subject[0] ? c->subject : "(no subject)";

    for (int i = 0; i < c->num_recipients; i++)
        store_mail(c->recipients[i], c->from_name, to_list, subj, c->body, date);

    char resp[128];
    snprintf(resp, sizeof(resp), "OK Delivered to %d mailboxes", c->num_recipients);
    send_line(c->fd, resp);

    // Build names string for log
    char rnames[256];
    snprintf(rnames, sizeof(rnames), "%s", c->recipients[0]);
    for (int i = 1; i < c->num_recipients; i++) {
        strncat(rnames, ", ", sizeof(rnames) - strlen(rnames) - 1);
        strncat(rnames, c->recipients[i], sizeof(rnames) - strlen(rnames) - 1);
    }
    log_msg("Mail delivered from \"%s\" to [%s] (%d recipient%s)",
            c->from_name, rnames, c->num_recipients,
            c->num_recipients == 1 ? "" : "s");
}

//  SMP LIST 
static void smp_list(Client *c) {
    char dir[256];
    snprintf(dir, sizeof(dir), "mailboxes/%s", c->authed_user);
    DIR *d = opendir(dir);
    if (!d) { send_line(c->fd, "OK 0 messages"); send_line(c->fd, "."); return; }

    // collect and sort IDs
    int ids[4096]; int nids = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        int id = atoi(ent->d_name);
        if (id > 0 && nids < 4096) ids[nids++] = id;
    }
    closedir(d);
    // bubble sort
    for (int i = 0; i < nids - 1; i++)
        for (int j = i+1; j < nids; j++)
            if (ids[j] < ids[i]) { int t = ids[i]; ids[i] = ids[j]; ids[j] = t; }

    char hdr[64];
    snprintf(hdr, sizeof(hdr), "OK %d messages", nids);
    send_line(c->fd, hdr);

    for (int k = 0; k < nids; k++) {
        char path[256];
        snprintf(path, sizeof(path), "mailboxes/%s/%d.txt", c->authed_user, ids[k]);
        FILE *f = fopen(path, "r");
        if (!f) continue;

        char from[512]="", subject[512]="", date[64]="";
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            trim_crlf(line);
            if (strncmp(line, "From: ", 6) == 0)   snprintf(from,    sizeof(from),    "%s", line+6);
            if (strncmp(line, "Subject: ", 9) == 0) snprintf(subject, sizeof(subject), "%s", line+9);
            if (strncmp(line, "Date: ", 6) == 0)    snprintf(date,    sizeof(date),    "%s", line+6);
        }
        fclose(f);

        char out[1200];
        snprintf(out, sizeof(out), "%d\t%s\t%s\t%s", ids[k], from, subject, date);
        send_line(c->fd, out);
    }
    send_line(c->fd, ".");
}

//  SMP READ 
static void smp_read(Client *c, int id) {
    char path[256];
    snprintf(path, sizeof(path), "mailboxes/%s/%d.txt", c->authed_user, id);
    FILE *f = fopen(path, "r");
    if (!f) { send_line(c->fd, "ERR No such message"); return; }

    send_line(c->fd, "OK");
    char line[MAX_LINE];
    while (fgets(line, sizeof(line), f)) {
        trim_crlf(line);
        // dot-stuffing
        if (line[0] == '.') {
            char stuffed[MAX_LINE + 2];
            stuffed[0] = '.';
            strncpy(stuffed + 1, line, MAX_LINE);
            send_line(c->fd, stuffed);
        } else {
            send_line(c->fd, line);
        }
    }
    fclose(f);
    send_line(c->fd, ".");
    log_msg("User %s READ message %d", c->authed_user, id);
}

//  SMP DELETE 
static void smp_delete(Client *c, int id) {
    char path[256];
    snprintf(path, sizeof(path), "mailboxes/%s/%d.txt", c->authed_user, id);
    if (remove(path) == 0) {
        send_line(c->fd, "OK Deleted");
        log_msg("User %s DELETE message %d", c->authed_user, id);
    } else {
        send_line(c->fd, "ERR No such message");
    }
}

//  Process one complete line from a client 
static int process_line(Client *c, char *line) {
    // returns 0 to keep connection, -1 to close

    switch (c->state) {

    //  MODE selection 
    case INIT:
        if (strcmp(line, "MODE SEND") == 0) {
            send_line(c->fd, "OK");
            log_msg("Client %s:%d selected MODE SEND", c->addr, c->port);
            c->state = SMTP_FROM;
        } else if (strcmp(line, "MODE RECV") == 0) {
            send_line(c->fd, "OK");
            log_msg("Client %s:%d selected MODE RECV", c->addr, c->port);
            // send auth challenge
            gen_nonce(c->nonce);
            char auth_line[64];
            snprintf(auth_line, sizeof(auth_line), "AUTH REQUIRED %s", c->nonce);
            send_line(c->fd, auth_line);
            c->state = SMP_AUTH;
            c->auth_attempts = 0;
        } else {
            send_line(c->fd, "ERR Unknown mode");
        }
        break;

    //  SMTP2 
    case SMTP_FROM:
        if (strncmp(line, "FROM ", 5) == 0) {
            strncpy(c->from_name, line + 5, sizeof(c->from_name) - 1);
            c->num_recipients = 0;
            c->subject[0] = '\0';
            c->body[0] = '\0';
            c->body_len = 0;
            send_line(c->fd, "OK Sender accepted");
            c->state = SMTP_TO;
        } else if (strcmp(line, "QUIT") == 0) {
            send_line(c->fd, "BYE");
            return -1;
        } else {
            send_line(c->fd, "ERR Bad sequence");
        }
        break;

    case SMTP_TO:
        if (strncmp(line, "TO ", 3) == 0) {
            char uname[MAX_USERNAME];
            strncpy(uname, line + 3, MAX_USERNAME - 1);
            uname[MAX_USERNAME - 1] = '\0';
            str_tolower(uname);
            if (find_user(uname) >= 0) {
                // deduplicate
                int dup = 0;
                for (int i = 0; i < c->num_recipients; i++)
                    if (strcmp(c->recipients[i], uname) == 0) { dup = 1; break; }
                if (!dup && c->num_recipients < MAX_RECIPIENTS)
                    strncpy(c->recipients[c->num_recipients++], uname, MAX_USERNAME - 1);
                send_line(c->fd, "OK Recipient accepted");
            } else {
                send_line(c->fd, "ERR No such user");
            }
        } else if (strncmp(line, "SUB", 3) == 0 && (line[3] == ' ' || line[3] == '\0')) {
            if (c->num_recipients == 0) { send_line(c->fd, "ERR Bad sequence"); break; }
            const char *subj = (line[3] == ' ') ? line + 4 : "";
            strncpy(c->subject, subj, sizeof(c->subject) - 1);
            send_line(c->fd, "OK Subject accepted");
            c->state = SMTP_BODY_CMD;
        } else if (strcmp(line, "QUIT") == 0) {
            send_line(c->fd, "BYE"); return -1;
        } else {
            send_line(c->fd, "ERR Bad sequence");
        }
        break;

    case SMTP_BODY_CMD:
        if (strcmp(line, "BODY") == 0) {
            if (c->num_recipients == 0) {
                send_line(c->fd, "ERR No valid recipients");
            } else {
                send_line(c->fd, "OK Send body, end with CRLF.CRLF");
                c->body[0] = '\0';
                c->body_len = 0;
                c->state = SMTP_BODY_DATA;
            }
        } else if (strcmp(line, "QUIT") == 0) {
            send_line(c->fd, "BYE"); return -1;
        } else {
            send_line(c->fd, "ERR Bad sequence");
        }
        break;

    case SMTP_BODY_DATA:
        if (strcmp(line, ".") == 0) {
            // dot terminator: deliver
            smtp_deliver(c);
            c->state = SMTP_FROM; // ready for another FROM or QUIT
        } else {
            // byte-unstuffing: if line starts with '.', strip one
            const char *actual = line;
            if (line[0] == '.') actual = line + 1;

            int linelen = strlen(actual);
            if (c->body_len + linelen + 2 > MAX_BODY) {
                // drain remaining body then error
                send_line(c->fd, "ERR Body too large");
                c->body[0] = '\0'; c->body_len = 0;
                // stay in body data state to consume rest, but flag overflow
                // Simple approach: reset to FROM state after consuming dot
                c->state = SMTP_FROM;
            } else {
                memcpy(c->body + c->body_len, actual, linelen);
                c->body_len += linelen;
                c->body[c->body_len++] = '\r';
                c->body[c->body_len++] = '\n';
                c->body[c->body_len] = '\0';
            }
        }
        break;

    //  SMP Authentication 
    case SMP_AUTH: {
        if (strncmp(line, "AUTH ", 5) != 0) {
            send_line(c->fd, "ERR Bad sequence");
            break;
        }
        char *rest = line + 5;
        char *sp = strchr(rest, ' ');
        if (!sp) { send_line(c->fd, "ERR Authentication failed"); break; }
        *sp = '\0';
        char *uname = rest;
        char *hash_str = sp + 1;

        int uidx = find_user(uname);
        if (uidx >= 0) {
            // compute expected hash
            char combined[MAX_PASSWORD + NONCE_LEN + 2];
            snprintf(combined, sizeof(combined), "%s%s", users[uidx].pass, c->nonce);
            unsigned long expected = djb2(combined);
            unsigned long received = strtoul(hash_str, NULL, 10);
            if (expected == received) {
                strncpy(c->authed_user, users[uidx].name, MAX_USERNAME - 1);
                char resp[64];
                snprintf(resp, sizeof(resp), "OK Welcome %s", c->authed_user);
                send_line(c->fd, resp);
                log_msg("Authentication successful for user %s", c->authed_user);
                c->state = SMP_CMD;
                break;
            }
        }
        c->auth_attempts++;
        log_msg("Authentication failed for user %s (attempt %d)", uname, c->auth_attempts);
        if (c->auth_attempts >= AUTH_ATTEMPTS) {
            send_line(c->fd, "ERR Too many failures");
            return -1;
        }
        send_line(c->fd, "ERR Authentication failed");
        break;
    }

    //  SMP Commands 
    case SMP_CMD:
        if (strcmp(line, "LIST") == 0) {
            log_msg("User %s LIST mailbox", c->authed_user);
            smp_list(c);
        } else if (strncmp(line, "READ ", 5) == 0) {
            int id = atoi(line + 5);
            if (id <= 0) { send_line(c->fd, "ERR No such message"); break; }
            smp_read(c, id);
        } else if (strncmp(line, "DELETE ", 7) == 0) {
            int id = atoi(line + 7);
            if (id <= 0) { send_line(c->fd, "ERR No such message"); break; }
            smp_delete(c, id);
        } else if (strcmp(line, "COUNT") == 0) {
            int cnt = count_mails(c->authed_user);
            char resp[64];
            snprintf(resp, sizeof(resp), "OK %d", cnt);
            send_line(c->fd, resp);
        } else if (strcmp(line, "QUIT") == 0) {
            send_line(c->fd, "BYE");
            return -1;
        } else {
            send_line(c->fd, "ERR Unknown command");
        }
        break;

    default:
        send_line(c->fd, "ERR Internal error");
        break;
    }
    return 0;
}

//  Receive and process data for one client 
// Returns -1 if client should be closed
static int client_recv(Client *c) {
    char tmp[4096];
    int n = recv(c->fd, tmp, sizeof(tmp) - 1, 0);
    if (n <= 0) return -1;
    tmp[n] = '\0';

    // append to line buffer
    if (c->buflen + n >= (int)(sizeof(c->buf) - 1)) {
        // buffer overflow: drop client
        return -1;
    }
    memcpy(c->buf + c->buflen, tmp, n);
    c->buflen += n;
    c->buf[c->buflen] = '\0';

    // process complete lines
    while (1) {
        char *crlf = strstr(c->buf, "\r\n");
        if (!crlf) break;
        *crlf = '\0';
        char line[MAX_LINE];
        strncpy(line, c->buf, MAX_LINE - 1);
        line[MAX_LINE - 1] = '\0';

        int restart = (crlf - c->buf) + 2;
        memmove(c->buf, c->buf + restart, c->buflen - restart + 1);
        c->buflen -= restart;

        if (process_line(c, line) < 0) return -1;
    }
    return 0;
}

//  Main 
int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <port> <userfile>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port\n"); return 1;
    }

    srand((unsigned)time(NULL));

    if (load_users(argv[2]) < 0) return 1;
    log_msg("Server started on port %d", port);
    log_msg("Loaded %d users from %s", num_users, argv[2]);

    // Create listening socket
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in saddr = {0};
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = INADDR_ANY;
    saddr.sin_port = htons((uint16_t)port);

    if (bind(lfd, (struct sockaddr *)&saddr, sizeof(saddr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(lfd, 16) < 0) { perror("listen"); return 1; }

    log_msg("Listening for connections...");

    while (1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        int maxfd = lfd;

        for (int i = 0; i < num_clients; i++) {
            FD_SET(clients[i].fd, &rfds);
            if (clients[i].fd > maxfd) maxfd = clients[i].fd;
        }

        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        int ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("select"); break;
        }

        // Check MODE timeout
        time_t now = time(NULL);
        for (int i = num_clients - 1; i >= 0; i--) {
            if (clients[i].state == INIT &&
                (now - clients[i].connect_time) >= MODE_TIMEOUT) {
                log_msg("Client %s:%d timed out waiting for MODE",
                        clients[i].addr, clients[i].port);
                remove_client(i);
            }
        }

        // New connection
        if (FD_ISSET(lfd, &rfds)) {
            struct sockaddr_in caddr;
            socklen_t caddrlen = sizeof(caddr);
            int cfd = accept(lfd, (struct sockaddr *)&caddr, &caddrlen);
            if (cfd >= 0) {
                Client *cl = new_client(cfd, &caddr);
                if (cl) {
                    log_msg("New connection from %s:%d", cl->addr, cl->port);
                    send_line(cfd, "WELCOME SimpleMail v1.0");
                } else {
                    log_msg("Max clients reached, rejecting connection");
                    close(cfd);
                }
            }
        }

        // Existing clients
        for (int i = num_clients - 1; i >= 0; i--) {
            if (FD_ISSET(clients[i].fd, &rfds)) {
                if (client_recv(&clients[i]) < 0)
                    remove_client(i);
            }
        }
    }

    close(lfd);
    return 0;
}