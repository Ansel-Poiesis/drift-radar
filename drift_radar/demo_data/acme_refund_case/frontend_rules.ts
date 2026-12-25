// Acme Cloud 前端结账与退款表单校验配置
// policy_version: v2.2

import { z } from "zod";

export const POLICY_VERSION = "v2.2";
export const AUTO_APPROVE_REFUND_LIMIT_CNY = 3000;
export const ALLOW_CUSTOM_DEPLOYMENT_REFUND = false;

export const RefundFormSchema = z.object({
  refundWindowDays: z.number().min(0).max(10),
  amountCny: z.number().min(0).max(3000),
});

export function canRequestFullRefund(daysSincePurchase: number): boolean {
  return daysSincePurchase <= 10;
}
