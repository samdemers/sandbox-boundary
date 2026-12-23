export const DEFAULT_ENV_ALLOWLIST = ["PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "HOME"];

export interface ScrubEnvOptions {
  source?: NodeJS.ProcessEnv;
  allowlist?: string[];
  extra?: Record<string, string>;
  proxyUrl: string;
  workloadId: string;
  homeDir: string;
}

export function scrubEnvironment(options: ScrubEnvOptions): NodeJS.ProcessEnv {
  const source = options.source ?? process.env;
  const allowlist = new Set((options.allowlist ?? DEFAULT_ENV_ALLOWLIST).map((key) => key.toUpperCase()));
  const env: NodeJS.ProcessEnv = {};

  for (const [key, value] of Object.entries(source)) {
    if (value === undefined) {
      continue;
    }
    if (allowlist.has(key.toUpperCase())) {
      env[key] = value;
    }
  }

  env.PATH = env.PATH ?? "/usr/bin:/bin";
  env.HOME = options.homeDir;
  env.HTTP_PROXY = options.proxyUrl;
  env.HTTPS_PROXY = options.proxyUrl;
  env.http_proxy = options.proxyUrl;
  env.https_proxy = options.proxyUrl;
  env.NO_PROXY = "";
  env.no_proxy = "";
  env.SBX_WORKLOAD_ID = options.workloadId;
  env.SBX_PROXY = options.proxyUrl;

  if (options.extra) {
    for (const [key, value] of Object.entries(options.extra)) {
      env[key] = value;
    }
  }
  return env;
}
