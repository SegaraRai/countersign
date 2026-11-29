-- How the last push to each browser went, shown on the devices page.
ALTER TABLE push_subscriptions ADD COLUMN last_success_at_ms INTEGER;
ALTER TABLE push_subscriptions ADD COLUMN last_error TEXT;
