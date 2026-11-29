/**
 * The curated list of software: products whose spellings, packages and vendor company are decided by a person.
 *
 * RULE for the data change that writes `tools` and `tool_names`: learned spellings never overwrite a
 * `via = 'curated'` row in `tool_names`, nor a `tools` row with `curated = 1`.
 */
export interface CuratedTool {
  key: string; // product tool ID
  name: string; // display name, at most 120 characters
  vendor: string; // display vendor, at most 120 characters
  spellings: string[]; // name keys merged into this tool, at most 50
  packages: string[]; // package tool IDs that belong to it, at most 50
  companyKey?: string; // ti_world companies.key, for breaches at the vendor
}

export const CURATED_TOOLS: readonly CuratedTool[] = [
  {
    key: 'apache/log4j',
    name: 'Apache Log4j',
    vendor: 'Apache Software Foundation',
    spellings: ['cpe:a:apache:log4j', 'cna:apache/log4j2', 'kev:apache/log4j2'],
    packages: ['pkg:maven/org.apache.logging.log4j%3Alog4j-core'],
  },
];
