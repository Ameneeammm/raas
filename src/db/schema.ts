import { relations, sql } from 'drizzle-orm';
import {
  boolean,
  index,
  integer,
  pgTable,
  serial,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

export const customers = pgTable('customers', {
  id: serial('id').primaryKey(),
  firebaseUid: text('firebase_uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name'),
  photoUrl: text('photo_url'),
  locale: text('locale').notNull().default('ar-SA'),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  lastLoginAt: timestamp('last_login_at', { withTimezone: true }).defaultNow().notNull(),
});

export const customerSessions = pgTable(
  'customer_sessions',
  {
    id: serial('id').primaryKey(),
    customerId: integer('customer_id')
      .references(() => customers.id, { onDelete: 'cascade' })
      .notNull(),
    sidHash: text('sid_hash').notNull().unique(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
  },
  (table) => [
    index('customer_sessions_customer_id_idx').on(table.customerId),
    index('customer_sessions_expires_at_idx').on(table.expiresAt),
  ],
);

export const internalOperators = pgTable('internal_operators', {
  id: serial('id').primaryKey(),
  firebaseUid: text('firebase_uid').unique(),
  email: text('email').notNull().unique(),
  role: text('role').notNull().default('operator'),
  isActive: boolean('is_active').notNull().default(true),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const profileRequests = pgTable(
  'profile_requests',
  {
    id: serial('id').primaryKey(),
    customerId: integer('customer_id')
      .references(() => customers.id, { onDelete: 'cascade' })
      .notNull(),
    status: text('status').notNull().default('draft'),
    businessName: text('business_name'),
    businessCategory: text('business_category'),
    businessType: text('business_type'),
    city: text('city'),
    district: text('district'),
    addressOrServiceArea: text('address_or_service_area'),
    phone: text('phone'),
    workingHours: text('working_hours'),
    websiteUrl: text('website_url'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('profile_requests_customer_id_idx').on(table.customerId),
    uniqueIndex('profile_requests_one_active_per_customer_idx')
      .on(table.customerId)
      .where(sql`${table.status} <> 'cancelled'`),
  ],
);

export const customersRelations = relations(customers, ({ many }) => ({
  profileRequests: many(profileRequests),
  customerSessions: many(customerSessions),
}));

export const customerSessionsRelations = relations(customerSessions, ({ one }) => ({
  customer: one(customers, {
    fields: [customerSessions.customerId],
    references: [customers.id],
  }),
}));

export const profileRequestsRelations = relations(profileRequests, ({ one }) => ({
  customer: one(customers, {
    fields: [profileRequests.customerId],
    references: [customers.id],
  }),
}));

export type CustomerRow = typeof customers.$inferSelect;
export type CustomerSessionRow = typeof customerSessions.$inferSelect;
export type InternalOperatorRow = typeof internalOperators.$inferSelect;
export type ProfileRequestRow = typeof profileRequests.$inferSelect;
