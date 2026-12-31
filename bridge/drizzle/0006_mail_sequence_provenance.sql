ALTER TABLE `conversation` ADD `mail_notice_id` text;--> statement-breakpoint
ALTER TABLE `messages` ADD `source_time_verified` integer DEFAULT 0 NOT NULL;