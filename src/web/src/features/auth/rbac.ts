import type { Permission, PrincipalProfile } from "../../lib/types/api";

export function hasPermission(
  principal: PrincipalProfile | null | undefined,
  permission: Permission,
): boolean {
  if (!principal) {
    return false;
  }
  return principal.permissions.includes(permission);
}

export function canAccessReviews(
  principal: PrincipalProfile | null | undefined,
): boolean {
  return hasPermission(principal, "reviews:read");
}

export function canClaimOrEscalateReview(
  principal: PrincipalProfile | null | undefined,
): boolean {
  return (
    principal?.principal_type === "USER_JWT" &&
    hasPermission(principal, "reviews:claim")
  );
}

export function canResolveReview(
  principal: PrincipalProfile | null | undefined,
): boolean {
  return (
    principal?.principal_type === "USER_JWT" &&
    hasPermission(principal, "reviews:resolve")
  );
}
