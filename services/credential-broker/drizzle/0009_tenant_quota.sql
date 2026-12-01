ALTER TABLE `tenant` ADD `quota` text;--> statement-breakpoint
ALTER TABLE `tenant` ADD `request_window` integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE `tenant` ADD `request_count` integer DEFAULT 0 NOT NULL;