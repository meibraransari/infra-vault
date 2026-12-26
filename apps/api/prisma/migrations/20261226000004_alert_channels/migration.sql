-- Add channel_type and last_error to WebhookEndpoint for Slack, Google Chat & Custom Webhook alerts
ALTER TABLE "WebhookEndpoint" ADD COLUMN IF NOT EXISTS "channel_type" TEXT NOT NULL DEFAULT 'CUSTOM';
ALTER TABLE "WebhookEndpoint" ADD COLUMN IF NOT EXISTS "last_error" TEXT;
