export module licrypto:tls.stream;
export import :tls.session;
import rstd;
using namespace rstd::prelude;
namespace licrypto::tls {
struct ConnectionOwner;
}
export namespace licrypto::tls {
struct StreamOptions {
  rstd::time::Duration handshake_timeout =
      rstd::time::Duration::from_secs(u64(10));
  rstd::time::Duration close_timeout = rstd::time::Duration::from_secs(u64(5));
  usize maximum_buffered_plaintext = usize(16384);
};
class Connector;
class Acceptor;
class Stream {
  rstd::sync::Arc<ConnectionOwner> owner_;
  explicit Stream(rstd::sync::Arc<ConnectionOwner> owner);
  friend class Connector;
  friend class Acceptor;

public:
  Stream(const Stream &) = delete;
  auto operator=(const Stream &) -> Stream & = delete;
  Stream(Stream &&) noexcept;
  auto operator=(Stream &&) noexcept -> Stream &;
  ~Stream();
  auto recv(usize maximum_size = usize(65536),
            rstd::alloc::SharedAllocator allocator = {}) const
      -> rstd::async::coro<CryptoResult<rstd::bytes::Bytes>>;
  auto send(rstd::bytes::Bytes input) const
      -> rstd::async::coro<CryptoResult<usize>>;
  auto send_all(rstd::bytes::Bytes input) const
      -> rstd::async::coro<CryptoResult<usize>>;
  auto flush() const -> rstd::async::coro<CryptoResult<empty>>;
  // Both modes flush close_notify and wait for native release. SendOnly
  // discards input; WaitPeer also drains trailing input through the peer's
  // close_notify. An earlier operation error is not replayed as a release
  // failure.
  auto close(CloseMode mode = CloseMode::WaitPeer) const
      -> rstd::async::coro<CryptoResult<empty>>;
  // Unclaimed failures stay with the connection when their operation is
  // canceled.
  auto take_error() -> Option<Error>;
  auto take_close_error() -> Option<Error>;
  auto application_protocol() const -> CryptoResult<rstd::bytes::Bytes>;
  auto negotiated_version() const -> CryptoResult<Version>;
  auto into_stream() && -> rstd::async::io::Stream;
};
class Connector {
  Context context_;
  StreamOptions options_;
  static auto connect_owned(Context context, rstd::net::TcpStream transport,
                            ServerName peer, StreamOptions options)
      -> rstd::async::coro<CryptoResult<Stream>>;
  static auto connect_owned(Context context, rstd::async::io::Stream transport,
                            ServerName peer, StreamOptions options)
      -> rstd::async::coro<CryptoResult<Stream>>;

public:
  explicit Connector(Context context, StreamOptions options = {})
      : context_(rstd::move(context)), options_(options) {}
  auto connect(rstd::net::TcpStream transport, ServerName peer) const
      -> rstd::async::coro<CryptoResult<Stream>>;
  auto connect(rstd::async::io::Stream transport, ServerName peer) const
      -> rstd::async::coro<CryptoResult<Stream>>;
};
class Acceptor {
  Context context_;
  StreamOptions options_;
  static auto accept_owned(Context context, rstd::net::TcpStream transport,
                           StreamOptions options)
      -> rstd::async::coro<CryptoResult<Stream>>;
  static auto accept_owned(Context context, rstd::async::io::Stream transport,
                           StreamOptions options)
      -> rstd::async::coro<CryptoResult<Stream>>;

public:
  explicit Acceptor(Context context, StreamOptions options = {})
      : context_(rstd::move(context)), options_(options) {}
  auto accept(rstd::net::TcpStream transport) const
      -> rstd::async::coro<CryptoResult<Stream>>;
  auto accept(rstd::async::io::Stream transport) const
      -> rstd::async::coro<CryptoResult<Stream>>;
};
} // namespace licrypto::tls
