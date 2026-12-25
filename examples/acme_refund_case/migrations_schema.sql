-- Acme Cloud 账务数据库约束迁移脚本
-- policy_version: v2.0

CREATE TABLE refund_requests (
    id BIGINT PRIMARY KEY,
    refund_window_days INT NOT NULL CHECK (refund_window_days <= 30),
    auto_approve_refund_limit NUMERIC(12, 2) NOT NULL CHECK (auto_approve_refund_limit <= 5000),
    allow_custom_deployment_refund BOOLEAN NOT NULL DEFAULT TRUE
);
