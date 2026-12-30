// honk: Goose extern FFI declarations for honk_net.h.

extern fn honk_net_listen(port: i64) -> i64;
extern fn honk_net_accept_nb(srv_fd: i64) -> i64;
extern fn honk_net_recv_nb(fd: i64, buf: u8[:]) -> i64;
extern fn honk_net_recv_all(fd: i64, buf: u8[:]) -> i64;
extern fn honk_net_send_nb(fd: i64, buf: const u8[:], off: i64) -> i64;
extern fn honk_net_send_all(fd: i64, buf: const u8[:]) -> i64;
extern fn honk_net_poll(fds: const i64[:], wants: const i64[:], out_ev: i64[:], timeout_ms: i64) -> i64;
extern fn honk_loop_create() -> i64;
extern fn honk_loop_add(lp: i64, fd: i64, want_write: i64) -> i64;
extern fn honk_loop_mod(lp: i64, fd: i64, want_write: i64) -> i64;
extern fn honk_loop_del(lp: i64, fd: i64);
extern fn honk_loop_wait(lp: i64, out_fds: i64[:], out_ev: i64[:], timeout_ms: i64) -> i64;
extern fn honk_loop_close(lp: i64);
extern fn honk_net_close(fd: i64);
extern fn honk_net_now_ms() -> i64;
extern fn honk_net_rand(out: u8[:]) -> i64;
extern fn honk_net_read_static(root: const u8[:], rel: const u8[:], out: u8[:]) -> i64;
