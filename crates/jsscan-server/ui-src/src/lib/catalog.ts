export interface ToolInfo {
  name: string;
  available: boolean;
  path?: string;
  version?: string;
  found_elsewhere?: string;
  [key: string]: unknown;
}

export interface ToolsResponse {
  registry?: ToolInfo[];
  kali?: ToolInfo[];
  passive?: Array<string | { name?: string; [key: string]: unknown }>;
  nuclei?: ToolInfo | null;
  [key: string]: unknown;
}
