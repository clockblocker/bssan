#include "bssan/core/process.hpp"

#include "bssan/core/string_utils.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace bssan {

namespace {

void close_fd(int& fd) {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

void set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

void set_cloexec(int fd) {
    const int flags = ::fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

void kill_process_group(pid_t pid) {
    if (pid <= 0) return;
    // Child called setpgid(0, 0), so pgid == pid.
    ::kill(-pid, SIGTERM);
    // Wait briefly (up to 150ms) for clean exit before SIGKILL.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
    int status = 0;
    while (std::chrono::steady_clock::now() < deadline) {
        pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid || (r < 0 && errno == ECHILD)) return;
        ::usleep(10000);
    }
    ::kill(-pid, SIGKILL);
}

bool is_executable_file(const std::filesystem::path& p) {
    struct stat st {};
    if (::stat(p.c_str(), &st) != 0) return false;
    if (!S_ISREG(st.st_mode)) return false;
    return ::access(p.c_str(), X_OK) == 0;
}

}  // namespace

std::optional<std::string> find_executable(std::string_view name) {
    if (name.empty()) return std::nullopt;
    if (name.find('/') != std::string_view::npos) {
        std::filesystem::path p(name);
        if (is_executable_file(p)) return p.string();
        return std::nullopt;
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return std::nullopt;
    std::string_view pv(path_env);
    std::size_t pos = 0;
    while (pos <= pv.size()) {
        std::size_t sep = pv.find(':', pos);
        if (sep == std::string_view::npos) sep = pv.size();
        std::string_view dir = pv.substr(pos, sep - pos);
        std::filesystem::path cand = dir.empty() ? std::filesystem::path(name)
                                                 : (std::filesystem::path(dir) / name);
        if (is_executable_file(cand)) return cand.string();
        if (sep == pv.size()) break;
        pos = sep + 1;
    }
    return std::nullopt;
}

TimedSubprocessResult run_timed_subprocess(
    const std::vector<std::string>& cmd,
    const std::optional<std::filesystem::path>& cwd,
    const std::optional<std::string_view>& input_text,
    std::optional<double> timeout_s) {
    TimedSubprocessResult res;
    if (cmd.empty()) {
        res.outcome.returncode = -1;
        res.outcome.stderr_text = "empty command";
        return res;
    }

    const bool has_timeout = timeout_s.has_value() && *timeout_s > 0.0;
    if (has_timeout) res.outcome.timeout_s = *timeout_s;

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};

    if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
        close_fd(out_pipe[0]); close_fd(out_pipe[1]);
        close_fd(err_pipe[0]); close_fd(err_pipe[1]);
        res.outcome.returncode = -1;
        res.outcome.stderr_text = std::string("pipe() failed: ") + std::strerror(errno);
        return res;
    }
    if (input_text.has_value()) {
        if (::pipe(in_pipe) != 0) {
            close_fd(out_pipe[0]); close_fd(out_pipe[1]);
            close_fd(err_pipe[0]); close_fd(err_pipe[1]);
            res.outcome.returncode = -1;
            res.outcome.stderr_text = std::string("pipe() failed: ") + std::strerror(errno);
            return res;
        }
    }

    set_cloexec(out_pipe[0]); set_cloexec(out_pipe[1]);
    set_cloexec(err_pipe[0]); set_cloexec(err_pipe[1]);
    if (in_pipe[0] >= 0) { set_cloexec(in_pipe[0]); set_cloexec(in_pipe[1]); }

    std::vector<char*> argv;
    argv.reserve(cmd.size() + 1);
    for (const auto& arg : cmd) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);

    const auto t0 = std::chrono::steady_clock::now();
    const pid_t pid = ::fork();
    if (pid < 0) {
        close_fd(in_pipe[0]); close_fd(in_pipe[1]);
        close_fd(out_pipe[0]); close_fd(out_pipe[1]);
        close_fd(err_pipe[0]); close_fd(err_pipe[1]);
        res.outcome.returncode = -1;
        res.outcome.stderr_text = std::string("fork() failed: ") + std::strerror(errno);
        return res;
    }

    if (pid == 0) {
        // Child process: isolate in its own process group so timeout kills the entire tree.
        ::setpgid(0, 0);

        if (in_pipe[0] >= 0) {
            ::dup2(in_pipe[0], STDIN_FILENO);
        } else {
            int devnull = ::open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                ::dup2(devnull, STDIN_FILENO);
                ::close(devnull);
            }
        }
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);

        close_fd(in_pipe[0]); close_fd(in_pipe[1]);
        close_fd(out_pipe[0]); close_fd(out_pipe[1]);
        close_fd(err_pipe[0]); close_fd(err_pipe[1]);

        if (cwd.has_value()) {
            if (::chdir(cwd->c_str()) != 0) {
                const char* msg = "chdir failed\n";
                (void)::write(STDERR_FILENO, msg, std::strlen(msg));
                ::_exit(127);
            }
        }
        ::execvp(argv[0], argv.data());
        const int err = errno;
        const char* prefix = "execvp failed: ";
        const char* emsg = std::strerror(err);
        (void)::write(STDERR_FILENO, prefix, std::strlen(prefix));
        (void)::write(STDERR_FILENO, emsg, std::strlen(emsg));
        (void)::write(STDERR_FILENO, "\n", 1);
        ::_exit(err == ENOENT ? 127 : 126);
    }

    // Parent process.
    // Ensure process group is established from parent side too (prevents race).
    ::setpgid(pid, pid);

    close_fd(in_pipe[0]);
    close_fd(out_pipe[1]);
    close_fd(err_pipe[1]);

    if (in_pipe[1] >= 0) set_nonblocking(in_pipe[1]);
    set_nonblocking(out_pipe[0]);
    set_nonblocking(err_pipe[0]);

    std::size_t in_offset = 0;
    const std::string_view in_sv = input_text.value_or(std::string_view{});
    if (in_pipe[1] >= 0 && in_sv.empty()) {
        close_fd(in_pipe[1]);
    }

    const auto deadline = has_timeout
        ? (t0 + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                    std::chrono::duration<double>(*timeout_s)))
        : std::chrono::steady_clock::time_point::max();

    bool timed_out = false;
    char buf[16384];

    // Ignore SIGPIPE during pipe writes if child exits early.
    struct sigaction sa_ign {};
    struct sigaction sa_old {};
    sa_ign.sa_handler = SIG_IGN;
    ::sigemptyset(&sa_ign.sa_mask);
    ::sigaction(SIGPIPE, &sa_ign, &sa_old);

    while (in_pipe[1] >= 0 || out_pipe[0] >= 0 || err_pipe[0] >= 0) {
        int poll_timeout_ms = 200;
        if (has_timeout) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                timed_out = true;
                break;
            }
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            poll_timeout_ms = static_cast<int>(std::min<int64_t>(std::max<int64_t>(rem, 1), 200));
        }

        struct pollfd fds[3];
        int nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (in_pipe[1] >= 0) {
            idx_in = nfds;
            fds[nfds++] = {in_pipe[1], POLLOUT, 0};
        }
        if (out_pipe[0] >= 0) {
            idx_out = nfds;
            fds[nfds++] = {out_pipe[0], POLLIN, 0};
        }
        if (err_pipe[0] >= 0) {
            idx_err = nfds;
            fds[nfds++] = {err_pipe[0], POLLIN, 0};
        }

        const int prc = ::poll(fds, static_cast<nfds_t>(nfds), poll_timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;

        if (idx_in >= 0 && (fds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (fds[idx_in].revents & (POLLERR | POLLHUP)) {
                close_fd(in_pipe[1]);
            } else {
                const ssize_t nw = ::write(in_pipe[1], in_sv.data() + in_offset, in_sv.size() - in_offset);
                if (nw > 0) {
                    in_offset += static_cast<std::size_t>(nw);
                    if (in_offset >= in_sv.size()) close_fd(in_pipe[1]);
                } else if (nw < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close_fd(in_pipe[1]);
                }
            }
        }

        auto drain_fd = [&](int& fd, std::string& dst, short revents) {
            if (revents & (POLLIN | POLLHUP | POLLERR)) {
                for (;;) {
                    const ssize_t nr = ::read(fd, buf, sizeof(buf));
                    if (nr > 0) {
                        dst.append(buf, static_cast<std::size_t>(nr));
                    } else if (nr == 0) {
                        close_fd(fd);
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        close_fd(fd);
                        break;
                    }
                }
            }
        };

        if (idx_out >= 0) drain_fd(out_pipe[0], res.outcome.stdout_text, fds[idx_out].revents);
        if (idx_err >= 0) drain_fd(err_pipe[0], res.outcome.stderr_text, fds[idx_err].revents);
    }

    ::sigaction(SIGPIPE, &sa_old, nullptr);

    if (timed_out) {
        kill_process_group(pid);
    }

    close_fd(in_pipe[1]);
    close_fd(out_pipe[0]);
    close_fd(err_pipe[0]);

    int status = 0;
    struct rusage ru {};
    pid_t wr = -1;
    do {
        wr = ::wait4(pid, &status, 0, &ru);
    } while (wr < 0 && errno == EINTR);

    const auto t1 = std::chrono::steady_clock::now();
    const double wall_s = std::chrono::duration<double>(t1 - t0).count();

    res.timing.wall_s = round_to(wall_s, 4);
    res.timing.timed_out = timed_out;
    if (wr == pid) {
        // On Linux, ru_maxrss is in kilobytes.
        res.timing.rss_mb = round_to(static_cast<double>(ru.ru_maxrss) / 1024.0, 2);
        const double u_s = static_cast<double>(ru.ru_utime.tv_sec) +
                           static_cast<double>(ru.ru_utime.tv_usec) / 1e6;
        const double s_s = static_cast<double>(ru.ru_stime.tv_sec) +
                           static_cast<double>(ru.ru_stime.tv_usec) / 1e6;
        res.timing.user_s = round_to(u_s, 4);
        res.timing.sys_s = round_to(s_s, 4);
    }

    if (timed_out) {
        res.outcome.returncode = -1;
        res.outcome.timed_out = true;
        char msg[128];
        std::snprintf(msg, sizeof(msg), "TimeoutError: command timed out after %.1fs", *timeout_s);
        if (!trim_sv(res.outcome.stderr_text).empty()) {
            res.outcome.stderr_text = std::string(msg) + "\n" + res.outcome.stderr_text;
        } else {
            res.outcome.stderr_text = msg;
        }
    } else if (wr == pid) {
        if (WIFEXITED(status)) {
            res.outcome.returncode = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            res.outcome.returncode = -WTERMSIG(status);
        } else {
            res.outcome.returncode = -1;
        }
    } else {
        res.outcome.returncode = -1;
    }

    return res;
}

SubprocessOutcome run_subprocess_guarded(
    const std::vector<std::string>& cmd,
    const std::optional<std::filesystem::path>& cwd,
    const std::optional<std::string_view>& input_text,
    std::optional<double> timeout_s) {
    return run_timed_subprocess(cmd, cwd, input_text, timeout_s).outcome;
}

}  // namespace bssan
