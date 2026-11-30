DO $migration_guard$
BEGIN
  IF current_user <> 'sultanix_migrator' THEN
    RAISE EXCEPTION 'Apply migrations only after SET ROLE sultanix_migrator';
  END IF;
END;
$migration_guard$;
--> statement-breakpoint
ALTER TABLE "permissions" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "user_identities" ENABLE ROW LEVEL SECURITY;--> statement-breakpoint
ALTER TABLE "users" ENABLE ROW LEVEL SECURITY;