// PSTerm - psterm_pty.c
// Starts a program on a new pseudo-terminal for the macOS (and Linux) build.
//
// Why C: .NET has no pseudo-terminal API, and the child of a fork() in a process
// with many threads may only call async-signal-safe functions until it execs.
// Managed code between the two (a P/Invoke stub, the GC) can deadlock, so the
// fork, the terminal setup and the exec all happen here, in plain C.
//
// The program becomes the leader of a new session with the terminal as its
// controlling terminal, which is what ssh needs to read a password from /dev/tty
// and to get SIGWINCH when the window is resized.

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <util.h>
#else
#include <pty.h>
#endif

#define EXPORT __attribute__((visibility("default")))

// Returns the child's pid and the terminal's master descriptor in *master_fd,
// or -errno when the terminal or the process could not be made. A program that
// cannot be executed shows up as exit code 127, as in a shell.
EXPORT int psterm_pty_spawn(const char *file, char *const argv[], char *const envp[],
                            const char *cwd, int cols, int rows, int *master_fd)
{
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)(cols > 0 ? cols : 80);
    ws.ws_row = (unsigned short)(rows > 0 ? rows : 24);

    struct termios tio;
    memset(&tio, 0, sizeof(tio));
    // A sane cooked default; the program changes what it needs (ssh switches to raw).
    tio.c_iflag = ICRNL | IXON | IXANY | IMAXBEL | BRKINT | IUTF8;
    tio.c_oflag = OPOST | ONLCR;
    tio.c_cflag = CREAD | CS8 | HUPCL;
    tio.c_lflag = ICANON | ISIG | IEXTEN | ECHO | ECHOE | ECHOK | ECHOKE | ECHOCTL;
    tio.c_cc[VEOF] = 4;       // ^D
    tio.c_cc[VEOL] = 255;
    tio.c_cc[VEOL2] = 255;
    tio.c_cc[VERASE] = 0x7f;  // DEL
    tio.c_cc[VWERASE] = 23;   // ^W
    tio.c_cc[VKILL] = 21;     // ^U
    tio.c_cc[VREPRINT] = 18;  // ^R
    tio.c_cc[VINTR] = 3;      // ^C
    tio.c_cc[VQUIT] = 0x1c;   // ^backslash
    tio.c_cc[VSUSP] = 26;     // ^Z
    tio.c_cc[VSTART] = 17;    // ^Q
    tio.c_cc[VSTOP] = 19;     // ^S
    tio.c_cc[VLNEXT] = 22;    // ^V
    tio.c_cc[VDISCARD] = 15;  // ^O
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;
#if defined(__APPLE__)
    tio.c_cc[VDSUSP] = 25;    // ^Y
    tio.c_cc[VSTATUS] = 20;   // ^T
#endif
    cfsetispeed(&tio, B38400);
    cfsetospeed(&tio, B38400);

    int master = -1;
    pid_t pid = forkpty(&master, NULL, &tio, &ws);
    if (pid < 0) return -errno;

    if (pid == 0)
    {
        // Child: async-signal-safe calls only from here to execve.

        // The .NET runtime blocks some signals and ignores SIGPIPE; both survive exec,
        // and an ssh that ignores SIGPIPE or never sees SIGINT misbehaves.
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;
        for (int s = 1; s < NSIG; s++)
        {
            if (s == SIGKILL || s == SIGSTOP) continue;
            sigaction(s, &dfl, NULL);
        }

        // Nothing of this process but the terminal reaches the program. The runtime
        // opens its own descriptors close-on-exec, but a library might not.
        for (int fd = 3; fd < 256; fd++) close(fd);

        if (cwd != NULL && cwd[0] != 0) (void)chdir(cwd);

        if (strchr(file, '/') != NULL)
            execve(file, argv, envp);
        else
        {
            // A bare name is looked for on PATH, as execvp would, but with our environment.
            const char *path = NULL;
            for (char *const *e = envp; e != NULL && *e != NULL; e++)
                if (strncmp(*e, "PATH=", 5) == 0) { path = *e + 5; break; }
            if (path == NULL) path = "/usr/bin:/bin:/usr/sbin:/sbin";

            char buf[1024];
            size_t flen = strlen(file);
            const char *p = path;
            while (*p != 0)
            {
                const char *end = strchr(p, ':');
                size_t dlen = end != NULL ? (size_t)(end - p) : strlen(p);
                if (dlen > 0 && dlen + 1 + flen + 1 <= sizeof(buf))
                {
                    memcpy(buf, p, dlen);
                    buf[dlen] = '/';
                    memcpy(buf + dlen + 1, file, flen + 1);
                    execve(buf, argv, envp);
                }
                if (end == NULL) break;
                p = end + 1;
            }
        }
        _exit(127);
    }

    // Parent: keep the master out of every other program this process starts.
    int flags = fcntl(master, F_GETFD);
    if (flags >= 0) fcntl(master, F_SETFD, flags | FD_CLOEXEC);
    // Non-blocking, so reads and writes can also wait for the wake-up pipe (see psterm_pty_read).
    int status_flags = fcntl(master, F_GETFL);
    if (status_flags >= 0) fcntl(master, F_SETFL, status_flags | O_NONBLOCK);

    *master_fd = master;
    return (int)pid;
}

EXPORT int psterm_pty_resize(int master_fd, int cols, int rows)
{
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = (unsigned short)cols;
    ws.ws_row = (unsigned short)rows;
    return ioctl(master_fd, TIOCSWINSZ, &ws) == 0 ? 0 : -errno;
}

// Waits until fd is ready (for reading, or for writing when for_write is set) or wake_fd is readable.
// select(), not poll(): poll() does not support devices on macOS. Returns 1 for fd, 0 for wake_fd, or -errno.
static int wait_ready(int fd, int for_write, int wake_fd)
{
    if (fd < 0 || fd >= FD_SETSIZE || wake_fd < 0 || wake_fd >= FD_SETSIZE) return -EBADF;
    for (;;)
    {
        fd_set reads, writes;
        FD_ZERO(&reads);
        FD_ZERO(&writes);
        if (for_write) FD_SET(fd, &writes); else FD_SET(fd, &reads);
        FD_SET(wake_fd, &reads);
        int top = fd > wake_fd ? fd : wake_fd;
        int r = select(top + 1, &reads, &writes, NULL, NULL);
        if (r < 0)
        {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (FD_ISSET(fd, for_write ? &writes : &reads)) return 1;
        if (FD_ISSET(wake_fd, &reads)) return 0;
    }
}

// Reads what the terminal has, waiting for it if need be. Returns the byte count, 0 when wake_fd
// became readable and there was nothing to read, or -errno (-EIO: nothing has the terminal open).
EXPORT int psterm_pty_read(int fd, int wake_fd, unsigned char *buffer, int count)
{
    for (;;)
    {
        ssize_t n = read(fd, buffer, (size_t)count);
        if (n > 0) return (int)n;
        if (n == 0) return -EIO;
        if (errno == EINTR) continue;
        if (errno != EAGAIN) return -errno;
        int r = wait_ready(fd, 0, wake_fd);
        if (r <= 0) return r;
    }
}

// Writes all of it. Returns 0, -ECANCELED when wake_fd became readable first, or -errno.
EXPORT int psterm_pty_write(int fd, int wake_fd, const unsigned char *buffer, int count)
{
    int done = 0;
    while (done < count)
    {
        ssize_t n = write(fd, buffer + done, (size_t)(count - done));
        if (n > 0) { done += (int)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN)
        {
            int r = wait_ready(fd, 1, wake_fd);
            if (r == 0) return -ECANCELED;
            if (r < 0) return r;
            continue;
        }
        return n < 0 ? -errno : -EIO;
    }
    return 0;
}

// A pipe for waking the reader and the writer: once a byte is written to *write_fd, *read_fd stays readable.
EXPORT int psterm_pty_pipe(int *read_fd, int *write_fd)
{
    int fds[2];
    if (pipe(fds) != 0) return -errno;
    for (int i = 0; i < 2; i++)
    {
        int flags = fcntl(fds[i], F_GETFD);
        if (flags >= 0) fcntl(fds[i], F_SETFD, flags | FD_CLOEXEC);
        int status_flags = fcntl(fds[i], F_GETFL);
        if (status_flags >= 0) fcntl(fds[i], F_SETFL, status_flags | O_NONBLOCK);
    }
    *read_fd = fds[0];
    *write_fd = fds[1];
    return 0;
}

EXPORT int psterm_pty_notify(int fd)
{
    unsigned char b = 1;
    for (;;)
    {
        ssize_t n = write(fd, &b, 1);
        if (n >= 0 || errno != EINTR) return 0;
    }
}

// Blocks until the child has ended, without reaping it: its process ID stays taken, so it can
// still be signalled safely, until psterm_pty_wait reaps it. Returns 0 or -errno.
EXPORT int psterm_pty_wait_exit(int pid)
{
    siginfo_t info;
    for (;;)
    {
        memset(&info, 0, sizeof(info));
        if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOWAIT) == 0) return 0;
        if (errno != EINTR) return -errno;
    }
}

EXPORT int psterm_pty_close(int fd)
{
    return close(fd) == 0 ? 0 : -errno;
}

// Waits for the child. Returns its exit code, 128 + the signal that ended it, or -errno.
EXPORT int psterm_pty_wait(int pid)
{
    int status = 0;
    for (;;)
    {
        pid_t r = waitpid((pid_t)pid, &status, 0);
        if (r == (pid_t)pid) break;
        if (r < 0 && errno == EINTR) continue;
        return -errno;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 0;
}

EXPORT int psterm_pty_kill(int pid, int signal)
{
    return kill((pid_t)pid, signal) == 0 ? 0 : -errno;
}
