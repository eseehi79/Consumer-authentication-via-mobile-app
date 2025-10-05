import { describe, expect, it } from "vitest";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const user1 = accounts.get("wallet_1")!;
const user2 = accounts.get("wallet_2")!;

describe("Consumer Authentication Contract", () => {
  
  it("should allow user registration", () => {
    const username = "john_doe";
    const passwordHash = new Uint8Array(32).fill(1); // Mock password hash
    const currentTime = 1000000;

    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("should prevent duplicate registration", () => {
    const username = "jane_doe";
    const passwordHash = new Uint8Array(32).fill(2);
    const currentTime = 1000000;

    // First registration
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user2
    );

    // Attempt duplicate registration
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user2
    );

    expect(result).toBeErr(Cl.uint(104)); // err-already-registered
  });

  it("should authenticate user and create session", () => {
    const username = "auth_user";
    const passwordHash = new Uint8Array(32).fill(3);
    const deviceId = "mobile-device-123";
    const currentTime = 1000000;

    // Register user first
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user1
    );

    // Authenticate
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "authenticate",
      [
        Cl.buffer(passwordHash),
        Cl.stringAscii(deviceId),
        Cl.uint(currentTime + 100)
      ],
      user1
    );

    expect(result).toBeOk(
      Cl.tuple({
        "session-id": Cl.buffer(expect.any(Uint8Array)),
        "expires-at": Cl.uint(currentTime + 100 + 86400)
      })
    );
  });

  it("should reject authentication with wrong password", () => {
    const username = "secure_user";
    const correctHash = new Uint8Array(32).fill(4);
    const wrongHash = new Uint8Array(32).fill(5);
    const deviceId = "mobile-device-456";
    const currentTime = 1000000;

    // Register user
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(correctHash),
        Cl.uint(currentTime)
      ],
      user2
    );

    // Try to authenticate with wrong password
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "authenticate",
      [
        Cl.buffer(wrongHash),
        Cl.stringAscii(deviceId),
        Cl.uint(currentTime + 100)
      ],
      user2
    );

    expect(result).toBeErr(Cl.uint(103)); // err-invalid-credentials
  });

  it("should check if user is registered", () => {
    const username = "check_user";
    const passwordHash = new Uint8Array(32).fill(6);
    const currentTime = 1000000;

    // Register user
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user1
    );

    // Check if registered
    const { result } = simnet.callReadOnlyFn(
      "Consauth_mobileapp",
      "is-user-registered",
      [Cl.principal(user1)],
      user1
    );

    expect(result).toBeBool(true);
  });

  it("should allow user to logout", () => {
    const username = "logout_user";
    const passwordHash = new Uint8Array(32).fill(7);
    const deviceId = "mobile-device-789";
    const currentTime = 1000000;

    // Register and authenticate
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user2
    );

    simnet.callPublicFn(
      "Consauth_mobileapp",
      "authenticate",
      [
        Cl.buffer(passwordHash),
        Cl.stringAscii(deviceId),
        Cl.uint(currentTime + 100)
      ],
      user2
    );

    // Logout
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "logout",
      [],
      user2
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("should allow password update with correct old password", () => {
    const username = "update_user";
    const oldHash = new Uint8Array(32).fill(8);
    const newHash = new Uint8Array(32).fill(9);
    const currentTime = 1000000;

    // Register user
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(oldHash),
        Cl.uint(currentTime)
      ],
      user1
    );

    // Update password
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "update-password",
      [
        Cl.buffer(oldHash),
        Cl.buffer(newHash)
      ],
      user1
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("should allow admin to force logout user", () => {
    const username = "admin_logout_user";
    const passwordHash = new Uint8Array(32).fill(10);
    const deviceId = "mobile-device-admin";
    const currentTime = 1000000;

    // Register and authenticate user
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user1
    );

    simnet.callPublicFn(
      "Consauth_mobileapp",
      "authenticate",
      [
        Cl.buffer(passwordHash),
        Cl.stringAscii(deviceId),
        Cl.uint(currentTime + 100)
      ],
      user1
    );

    // Admin force logout
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "admin-force-logout",
      [Cl.principal(user1)],
      deployer
    );

    expect(result).toBeOk(Cl.bool(true));
  });

  it("should prevent non-admin from force logout", () => {
    const username = "non_admin_test";
    const passwordHash = new Uint8Array(32).fill(11);
    const deviceId = "mobile-device-test";
    const currentTime = 1000000;

    // Register and authenticate user
    simnet.callPublicFn(
      "Consauth_mobileapp",
      "register-user",
      [
        Cl.stringAscii(username),
        Cl.buffer(passwordHash),
        Cl.uint(currentTime)
      ],
      user2
    );

    simnet.callPublicFn(
      "Consauth_mobileapp",
      "authenticate",
      [
        Cl.buffer(passwordHash),
        Cl.stringAscii(deviceId),
        Cl.uint(currentTime + 100)
      ],
      user2
    );

    // Non-admin tries force logout
    const { result } = simnet.callPublicFn(
      "Consauth_mobileapp",
      "admin-force-logout",
      [Cl.principal(user2)],
      user1 // Not the deployer/admin
    );

    expect(result).toBeErr(Cl.uint(100)); // err-owner-only
  });
});