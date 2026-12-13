export module licrypto:tls.session;
export import :tls.context;
import rstd;
using namespace rstd::prelude;
namespace licrypto::tls {
struct SessionState;
}
export namespace licrypto::tls {
class Session {
  Option<Box<SessionState>> state_;
  explicit Session(Box<SessionState> state);

public:
  Session(const Session &) = delete;
  auto operator=(const Session &) -> Session & = delete;
  Session(Session &&) noexcept;
  auto operator=(Session &&) noexcept -> Session &;
  ~Session();
  static auto client(const Context &context, ServerName name)
      -> CryptoResult<Session>;
  static auto server(const Context &context) -> CryptoResult<Session>;
  auto feed(slice<u8> input) -> CryptoResult<usize>;
  auto drain(usize maximum_size = usize(16384))
      -> CryptoResult<rstd::bytes::Bytes>;
  auto handshake() -> CryptoResult<bool>;
  auto read(usize maximum_size, rstd::alloc::SharedAllocator allocator = {})
      -> CryptoResult<Option<rstd::bytes::Bytes>>;
  auto start_write(rstd::bytes::Bytes input) -> CryptoResult<empty>;
  auto write() -> CryptoResult<Option<usize>>;
  auto shutdown(CloseMode mode = CloseMode::WaitPeer) -> CryptoResult<bool>;
  auto transport_eof() -> CryptoResult<empty>;
  auto progress() const -> Progress;
  auto application_protocol() const -> CryptoResult<rstd::bytes::Bytes>;
  auto negotiated_version() const -> CryptoResult<Version>;
};
} // namespace licrypto::tls
