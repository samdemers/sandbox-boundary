export class SandboxBoundaryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "SandboxBoundaryError";
    this.code = code;
  }
}

export class PolicyValidationError extends SandboxBoundaryError {
  readonly issues: string[];

  constructor(issues: string[]) {
    super("POLICY_INVALID", `Policy validation failed:\n- ${issues.join("\n- ")}`);
    this.name = "PolicyValidationError";
    this.issues = issues;
  }
}

export class SecretStoreError extends SandboxBoundaryError {
  constructor(message: string) {
    super("SECRET_STORE", message);
    this.name = "SecretStoreError";
  }
}

export class ProxyDeniedError extends SandboxBoundaryError {
  readonly reason: string;
  readonly statusCode: number;

  constructor(reason: string, statusCode = 403) {
    super("PROXY_DENIED", reason);
    this.name = "ProxyDeniedError";
    this.reason = reason;
    this.statusCode = statusCode;
  }
}
