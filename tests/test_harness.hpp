#ifndef PACKETSCRIBE_TEST_HARNESS_HPP
#define PACKETSCRIBE_TEST_HARNESS_HPP

#include <cmath>
#include <cstdint>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace ps_test {

struct TestFailure {
    std::string message;
};

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

inline int register_test(std::string name, std::function<void()> fn) {
    registry().push_back(TestCase{std::move(name), std::move(fn)});
    return 0;
}

inline void fail(const char* file, int line, const std::string& msg) {
    std::ostringstream oss;
    oss << file << ":" << line << ": " << msg;
    throw TestFailure{oss.str()};
}

template <typename A, typename B>
inline void assert_eq(const char* file, int line, const char* expr_a, const char* expr_b,
                      const A& a, const B& b) {
    if (!(a == b)) {
        std::ostringstream oss;
        oss << "expected " << expr_a << " == " << expr_b << " (got " << a << " vs " << b << ")";
        fail(file, line, oss.str());
    }
}

inline void assert_near(const char* file, int line, const char* expr_a, const char* expr_b,
                        double a, double b, double tol) {
    if (std::fabs(a - b) > tol) {
        std::ostringstream oss;
        oss << "expected " << expr_a << " ~= " << expr_b << " within " << tol
            << " (got " << a << " vs " << b << ")";
        fail(file, line, oss.str());
    }
}

inline int run_all() {
    int passed = 0;
    int failed = 0;
    for (const auto& tc : registry()) {
        try {
            tc.fn();
            ++passed;
            std::cout << "[PASS] " << tc.name << "\n";
        } catch (const TestFailure& e) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << "\n       " << e.message << "\n";
        } catch (const std::exception& e) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << "\n       unexpected exception: "
                      << e.what() << "\n";
        } catch (...) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << "\n       unknown exception\n";
        }
    }
    std::cout << "Summary: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}

}  // namespace ps_test

#define PS_TEST(test_name)                                                              \
    static void ps_test_fn_##test_name();                                               \
    static const int ps_test_reg_##test_name =                                          \
        ::ps_test::register_test(#test_name, ps_test_fn_##test_name);                   \
    static void ps_test_fn_##test_name()

#define PS_ASSERT_TRUE(cond)                                                            \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            ::ps_test::fail(__FILE__, __LINE__, "expected true: " #cond);               \
        }                                                                               \
    } while (0)

#define PS_ASSERT_FALSE(cond)                                                           \
    do {                                                                                \
        if ((cond)) {                                                                   \
            ::ps_test::fail(__FILE__, __LINE__, "expected false: " #cond);              \
        }                                                                               \
    } while (0)

#define PS_ASSERT_EQ(a, b)                                                              \
    ::ps_test::assert_eq(__FILE__, __LINE__, #a, #b, (a), (b))

#define PS_ASSERT_NE(a, b)                                                              \
    do {                                                                                \
        if (!((a) != (b))) {                                                            \
            ::ps_test::fail(__FILE__, __LINE__, "expected " #a " != " #b);              \
        }                                                                               \
    } while (0)

#define PS_ASSERT_NEAR(a, b, tol)                                                       \
    ::ps_test::assert_near(__FILE__, __LINE__, #a, #b, static_cast<double>(a),          \
                           static_cast<double>(b), static_cast<double>(tol))

#endif /* PACKETSCRIBE_TEST_HARNESS_HPP */
