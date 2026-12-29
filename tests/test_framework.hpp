#ifndef BYTECHECK_TEST_FRAMEWORK_HPP
#define BYTECHECK_TEST_FRAMEWORK_HPP

#include <exception>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace bctest {

struct SkipException : std::runtime_error {
  explicit SkipException(const std::string& reason) : std::runtime_error(reason) {}
};

struct FailException : std::runtime_error {
  explicit FailException(const std::string& msg) : std::runtime_error(msg) {}
};

struct TestCase {
  std::string name;
  std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

inline void register_test(const std::string& name, std::function<void()> fn) {
  registry().push_back(TestCase{name, std::move(fn)});
}

struct Registrar {
  Registrar(const std::string& name, std::function<void()> fn) {
    register_test(name, std::move(fn));
  }
};

#define BC_CONCAT_IMPL(a, b) a##b
#define BC_CONCAT(a, b) BC_CONCAT_IMPL(a, b)
#define BC_TEST(name) \
  static void BC_CONCAT(bc_test_fn_, __LINE__)(); \
  static ::bctest::Registrar BC_CONCAT(bc_test_reg_, __LINE__)(name, BC_CONCAT(bc_test_fn_, __LINE__)); \
  static void BC_CONCAT(bc_test_fn_, __LINE__)()

#define BC_SKIP(reason) throw ::bctest::SkipException(reason)

#define BC_ASSERT(cond) \
  do { \
    if (!(cond)) { \
      std::ostringstream _bc_os; \
      _bc_os << __FILE__ << ":" << __LINE__ << ": assertion failed: " #cond; \
      throw ::bctest::FailException(_bc_os.str()); \
    } \
  } while (0)

#define BC_ASSERT_EQ(actual, expected) \
  do { \
    const auto _bc_a = (actual); \
    const auto _bc_e = (expected); \
    if (!(_bc_a == _bc_e)) { \
      std::ostringstream _bc_os; \
      _bc_os << __FILE__ << ":" << __LINE__ << ": equality failed (" #actual " == " #expected ")"; \
      throw ::bctest::FailException(_bc_os.str()); \
    } \
  } while (0)

inline int run_all(const std::string& suite_name) {
  std::size_t passed = 0;
  std::size_t failed = 0;
  std::size_t skipped = 0;
  for (const auto& tc : registry()) {
    try {
      tc.fn();
      ++passed;
      std::cout << "[PASS] " << tc.name << "\n";
    } catch (const SkipException& s) {
      ++skipped;
      std::cout << "[SKIP] " << tc.name << " (" << s.what() << ")\n";
    } catch (const std::exception& e) {
      ++failed;
      std::cerr << "[FAIL] " << tc.name << ": " << e.what() << "\n";
    } catch (...) {
      ++failed;
      std::cerr << "[FAIL] " << tc.name << ": unknown exception\n";
    }
  }
  std::cout << suite_name << ": total=" << registry().size()
            << " pass=" << passed << " fail=" << failed << " skip=" << skipped << "\n";
  return failed == 0 ? 0 : 1;
}

}  // namespace bctest

#endif  // BYTECHECK_TEST_FRAMEWORK_HPP
