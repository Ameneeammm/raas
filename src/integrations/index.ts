/**
 * Phase 0 Integration Boundary
 *
 * External integrations (Google Business Profile OAuth with `business.manage`,
 * Google Business Profile APIs, Google Places duplicate checks, and Saudi payment
 * gateways) are intentionally out of scope for Phase 0 and will be implemented
 * in subsequent, independently tested phases.
 */

export const PHASE_0_DEFERRED_INTEGRATIONS = [
  'google_business_profile_oauth',
  'google_business_profile_api',
  'google_places_duplicate_detection',
  'saudi_payment_gateway',
] as const;
