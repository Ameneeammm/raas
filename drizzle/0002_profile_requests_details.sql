ALTER TABLE "profile_requests" ADD COLUMN "business_category" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "business_type" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "city" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "district" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "address_or_service_area" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "phone" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "working_hours" text;--> statement-breakpoint
ALTER TABLE "profile_requests" ADD COLUMN "website_url" text;--> statement-breakpoint
CREATE INDEX "profile_requests_customer_id_idx" ON "profile_requests" USING btree ("customer_id");--> statement-breakpoint
CREATE UNIQUE INDEX "profile_requests_one_active_per_customer_idx" ON "profile_requests" USING btree ("customer_id") WHERE "profile_requests"."status" <> 'cancelled';