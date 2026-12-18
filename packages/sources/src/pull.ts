import type { JobRequest } from '@ti/core/control';
import type { CredentialName } from '@ti/core/types';

/**
 * How one source is pulled, as data. Each pattern reads only its own block; the generic code in
 * `@ti/patterns` holds no source-specific URLs, selectors or columns.
 */
export interface PullConfig {
  /** GitHub only. `repo` is 'owner/name'; `branch` defaults to 'main'; `include` takes globs. */
  git?: {
    repo: string;
    branch?: string;
    include: string[];
    /** Most files matching `include` an archive load reads. Default 400,000; hard ceiling 1,000,000. */
    maxFiles?: number;
    /** Most uncompressed bytes an archive load reads. Default 4 GiB; hard ceiling 20 GiB. */
    maxBytes?: number;
  };
  /** A newest-first CSV list. Columns are zero-based; `itemUrl` has a `{ref}` placeholder. */
  changelist?: {
    listUrl: string;
    timeColumn: number;
    refColumn: number;
    itemUrl: string;
    rangeBytes?: number;
    /** Keep only lines whose ref's text before the first `/` is listed. */
    refPrefixes?: string[];
  };
  since?: {
    url: string;
    startParam: string;
    endParam?: string;
    offsetParam: string;
    limitParam: string;
    /** Dotted paths into the response. */
    itemsPath: string;
    idPath: string;
    totalPath?: string;
    maxWindowDays?: number;
    lookbackDays?: number;
    auth?: { header: string; credential: CredentialName };
    /**
     * A bulk file for the first load, when the API is too slow to page from the start (CPE dictionary: 1.9 M names).
     * With no cursor the pattern hands this URL to the `first-load` job instead of the API URL, and the cursor starts
     * a day back (a fallback only). Wins over `lookbackDays`.
     *
     * `asOf` says when the file was built: `pattern`'s group 1, an ISO timestamp with a zone, read from the first
     * 4 KB of `asOf.url`. The job reads it before the download and sends it as the source's cursor, so the first
     * update starts exactly where the file ends. A job that cannot read it fails.
     */
    firstLoad?: { url: string; asOf?: { url: string; pattern: string } };
  };
  fingerprint?: {
    url: string;
    format: 'json' | 'csv';
    itemsPath?: string;
    key: string;
    /** Regex; group 1 is the version, read from the first `bytes` bytes. */
    version?: { bytes: number; pattern: string };
  };
  feed?: { url: string; order?: 'newest-first' | 'oldest-first' };
  page?: {
    url: string;
    item: string;
    key: string;
    order?: 'newest-first' | 'oldest-first';
    fields: Record<string, string | { selector: string; attr: string }>;
  };
  /** A `{version}` in `url` is replaced by the version the `version` block reads (`[A-Za-z0-9._-]` only). */
  heavy?: { url: string; version?: { url: string; pattern: string; bytes?: number } };
  /**
   * GitHub only: the published repository security advisories of each repo in `repos` ('owner/name'), read from
   * `GET /repos/{repo}/security-advisories` with the token, through the GitHub guard. `since` (an ISO date) drops
   * advisories published before it.
   */
  repoAdvisories?: { repos: string[]; since?: string };
  /** For `heavy: true` sources. Default 'big-file'. */
  jobKind?: JobRequest['kind'];
}
