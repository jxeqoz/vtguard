#pragma once

#include "guard.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <stop_token>
#include <thread>

namespace vtguard {

class watchdog {
public:
    using event_handler = std::function<void(const report&, const repair_summary&)>;

    watchdog(guard& target, std::chrono::milliseconds interval, restore_source source = restore_source::disk, unsigned checks = check::all)
        : guard_(target), interval_(interval), source_(source), checks_(checks)
    {
    }

    watchdog(const watchdog&) = delete;
    watchdog& operator=(const watchdog&) = delete;

    ~watchdog() { stop(); }

    void on_event(event_handler handler) { handler_ = std::move(handler); }

    void start()
    {
        if (thread_.joinable()) {
            return;
        }
        thread_ = std::jthread([this](std::stop_token token) { run(token); });
    }

    void stop()
    {
        if (thread_.joinable()) {
            thread_.request_stop();
            thread_.join();
        }
    }

    std::size_t passes() const noexcept { return passes_.load(); }
    std::size_t detections() const noexcept { return detections_.load(); }
    std::size_t repairs() const noexcept { return repairs_.load(); }

private:
    void run(std::stop_token token)
    {
        std::mutex wait_mutex;
        std::condition_variable_any wake;
        while (!token.stop_requested()) {
            report found = guard_.verify(checks_);
            ++passes_;
            if (!found.clean()) {
                ++detections_;
                repair_summary summary = guard_.repair(source_, checks_);
                repairs_ += summary.repaired();
                if (handler_) {
                    handler_(found, summary);
                }
            }
            std::unique_lock lock(wait_mutex);
            wake.wait_for(lock, token, interval_, [] { return false; });
        }
    }

    guard& guard_;
    std::chrono::milliseconds interval_;
    restore_source source_;
    unsigned checks_;
    event_handler handler_;
    std::atomic<std::size_t> passes_{0};
    std::atomic<std::size_t> detections_{0};
    std::atomic<std::size_t> repairs_{0};
    std::jthread thread_;
};

}
