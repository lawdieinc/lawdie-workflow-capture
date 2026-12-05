import type { DesktopUserProfile } from "./desktopAuthStore.js";

export interface ClerkMembershipCheckResult {
  active: boolean;
  user?: DesktopUserProfile;
  reason?: string;
}

export interface ClerkDirectoryVerifier {
  verifyUserAndOrgMembership(userId: string, orgId: string): Promise<ClerkMembershipCheckResult>;
}

interface ClerkUserApiResponse {
  id: string;
  banned?: boolean;
  locked?: boolean;
  first_name?: string | null;
  last_name?: string | null;
  primary_email_address_id?: string | null;
  email_addresses?: Array<{ id: string; email_address: string }>;
}

interface ClerkMembershipApiResponse {
  data?: Array<{
    organization?: {
      id: string;
      name: string;
    };
  }>;
}

export class LiveClerkDirectoryVerifier implements ClerkDirectoryVerifier {
  constructor(private readonly secretKey: string) {}

  async verifyUserAndOrgMembership(
    userId: string,
    orgId: string
  ): Promise<ClerkMembershipCheckResult> {
    if (!this.secretKey) {
      return { active: false, reason: "clerk_not_configured" };
    }

    const headers = { Authorization: `Bearer ${this.secretKey}` };
    const [userRes, membershipsRes] = await Promise.all([
      fetch(`https://api.clerk.com/v1/users/${encodeURIComponent(userId)}`, { headers }),
      fetch(
        `https://api.clerk.com/v1/users/${encodeURIComponent(userId)}/organization_memberships?limit=100`,
        { headers }
      ),
    ]);

    if (userRes.status === 404) {
      return { active: false, reason: "user_inactive" };
    }
    if (!userRes.ok || !membershipsRes.ok) {
      throw new Error(`Clerk API verification error (${userRes.status}/${membershipsRes.status})`);
    }

    const userJson = (await userRes.json()) as ClerkUserApiResponse;
    if (userJson.banned || userJson.locked) {
      return { active: false, reason: "user_inactive" };
    }

    const membershipsJson = (await membershipsRes.json()) as ClerkMembershipApiResponse;
    const match = (membershipsJson.data ?? []).find((m) => m.organization?.id === orgId);
    if (!match?.organization) {
      return { active: false, reason: "org_membership_revoked" };
    }

    const primaryEmail =
      userJson.email_addresses?.find((e) => e.id === userJson.primary_email_address_id)
        ?.email_address ??
      userJson.email_addresses?.[0]?.email_address ??
      "";
    const fullName = [userJson.first_name, userJson.last_name].filter(Boolean).join(" ").trim();

    return {
      active: true,
      user: {
        userId,
        email: primaryEmail,
        name: fullName || primaryEmail || userId,
        orgId: match.organization.id,
        orgName: match.organization.name || match.organization.id,
      },
    };
  }
}

export class StaticClerkDirectoryVerifier implements ClerkDirectoryVerifier {
  constructor(private readonly impl?: (userId: string, orgId: string) => Promise<ClerkMembershipCheckResult>) {}

  async verifyUserAndOrgMembership(
    userId: string,
    orgId: string
  ): Promise<ClerkMembershipCheckResult> {
    if (this.impl) {
      return this.impl(userId, orgId);
    }
    return {
      active: true,
      user: {
        userId,
        email: `${userId}@example.com`,
        name: userId,
        orgId,
        orgName: orgId,
      },
    };
  }
}
