DO $migration_guard$
BEGIN
  IF current_user <> 'sultanix_migrator' THEN
    RAISE EXCEPTION 'Apply migrations only after SET ROLE sultanix_migrator';
  END IF;
END;
$migration_guard$;
--> statement-breakpoint
ALTER TABLE "audit_events" ADD CONSTRAINT "audit_events_business_actor_membership_fk" FOREIGN KEY ("business_id","actor_user_id") REFERENCES "public"."business_memberships"("business_id","user_id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "employees" ADD CONSTRAINT "employees_business_linked_membership_fk" FOREIGN KEY ("business_id","linked_user_id") REFERENCES "public"."business_memberships"("business_id","user_id") ON DELETE restrict ON UPDATE no action;