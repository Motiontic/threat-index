// The client method types for the software registry and My Stack. Wire shapes come from `@ti/core/tools-api`.
import type {
  StackActivityResponse,
  StackAddBodyT,
  StackItem,
  StackListResponse,
  StackPatchBodyT,
  ToolKind,
  ToolResponse,
  ToolSearchResponse,
  ToolVersionCheckResponse,
  VersionCheckBodyT,
} from '@ti/core/tools-api';

export type {
  StackActivityItem,
  StackActivityResponse,
  StackAddBodyT,
  StackItem,
  StackListResponse,
  StackPatchBodyT,
  ToolBreach,
  ToolHit,
  ToolKind,
  ToolResponse,
  ToolSearchResponse,
  ToolThreat,
  ToolVersionCheckResponse,
  VersionCheckBodyT,
} from '@ti/core/tools-api';

/** A merged tool: the API answered 301. `movedTo` is the page path of the tool it now belongs to. */
export interface ToolMoved {
  movedTo: string;
}

/** The public calls (no auth). Part of `SiteData`. */
export interface SiteToolsData {
  /** Search the registry by name. */
  tools: (q?: string, kind?: ToolKind, cursor?: string) => Promise<ToolSearchResponse>;
  /** One tool's page data; null when MTI has no records for it (or the ID is not valid). */
  tool: (id: string, cursor?: string) => Promise<ToolResponse | ToolMoved | null>;
  /** Check a version. A POST: a version is never sent in a URL. Null when MTI has no records for the tool. */
  versionCheck: (body: VersionCheckBodyT) => Promise<ToolVersionCheckResponse | null>;
}

/** The signed-in My Stack calls. Part of `AccountClient`. */
export interface AccountStackData {
  stackList: () => Promise<StackListResponse>;
  stackAdd: (body: StackAddBodyT) => Promise<StackItem>;
  stackPatch: (id: string, body: StackPatchBodyT) => Promise<StackItem>;
  stackRemove: (id: string) => Promise<void>;
  stackActivity: (cursor?: string) => Promise<StackActivityResponse>;
}
