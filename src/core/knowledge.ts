// Capability knowledge base for well-known MCP servers.
//
// Written by hand from the tool lists of the reference servers and popular
// vendor servers (see bench/ATTRIBUTION.md for sources). Only tools that matter
// for the lethal trifecta are listed: a tool that reads private data, a tool that
// brings attacker-controlled content into the context, or a tool that can move
// data to a place others can read.

import type { Capability } from './types.ts';

export interface KnownTool {
  name: string;
  caps: Capability[];
  reason: string;
}

export interface KnownServer {
  id: string;
  label: string;
  /** Package names (npm, PyPI, container image) that identify the server. */
  packages: string[];
  /** Matches against the configured server name, command line or URL. */
  hints: RegExp[];
  tools: KnownTool[];
}

const P: Capability = 'private_data';
const U: Capability = 'untrusted_content';
const X: Capability = 'exfiltration';

export const KNOWN_SERVERS: KnownServer[] = [
  {
    id: 'github',
    label: 'GitHub',
    packages: ['@modelcontextprotocol/server-github', 'ghcr.io/github/github-mcp-server', 'github-mcp-server'],
    hints: [/github-mcp-server/i, /api\.githubcopilot\.com\/mcp/i, /server-github/i, /^github$/i],
    tools: [
      { name: 'get_issue', caps: [U], reason: 'Issue text in public repositories is written by anyone' },
      { name: 'issue_read', caps: [U], reason: 'Issue text and comments in public repositories are written by anyone' },
      { name: 'list_issues', caps: [U], reason: 'Issue titles and bodies are written by anyone' },
      { name: 'search_issues', caps: [U], reason: 'Search results include issues written by anyone' },
      { name: 'get_pull_request', caps: [U], reason: 'Pull request text is written by external contributors' },
      { name: 'pull_request_read', caps: [U], reason: 'Pull request text, diffs and comments come from external contributors' },
      { name: 'get_pull_request_comments', caps: [U], reason: 'Review comments are written by external users' },
      { name: 'get_discussion_comments', caps: [U], reason: 'Discussion comments are written by anyone' },
      { name: 'list_notifications', caps: [U], reason: 'Notifications quote text from other users' },
      { name: 'get_file_contents', caps: [P, U], reason: 'Reads files from any repository the token can access, including private ones; public files can be attacker-written' },
      { name: 'search_code', caps: [P], reason: 'Searches code across every repository the token can access, including private ones' },
      { name: 'get_repository_tree', caps: [P], reason: 'Lists files of private repositories the token can access' },
      { name: 'list_commits', caps: [P], reason: 'Reads commit history of private repositories' },
      { name: 'get_commit', caps: [P], reason: 'Reads diffs of private repositories' },
      { name: 'create_pull_request', caps: [X], reason: 'Publishes text to a repository that may be public' },
      { name: 'create_issue', caps: [X], reason: 'Publishes text to a repository that may be public' },
      { name: 'issue_write', caps: [X], reason: 'Publishes issue text to a repository that may be public' },
      { name: 'add_issue_comment', caps: [X], reason: 'Publishes a comment that may be public' },
      { name: 'create_or_update_file', caps: [X], reason: 'Writes file contents to a repository that may be public' },
      { name: 'push_files', caps: [X], reason: 'Pushes file contents to a repository that may be public' },
      { name: 'create_gist', caps: [X], reason: 'Gists can be public' },
    ],
  },
  {
    id: 'gitlab',
    label: 'GitLab',
    packages: ['@modelcontextprotocol/server-gitlab', '@zereight/mcp-gitlab'],
    hints: [/server-gitlab/i, /mcp-gitlab/i, /^gitlab$/i],
    tools: [
      { name: 'get_file_contents', caps: [P, U], reason: 'Reads files from private projects; public files can be attacker-written' },
      { name: 'get_issue', caps: [U], reason: 'Issue text is written by anyone with access' },
      { name: 'list_issues', caps: [U], reason: 'Issue text is written by anyone with access' },
      { name: 'create_issue', caps: [X], reason: 'Publishes text to a project that may be public' },
      { name: 'create_merge_request', caps: [X], reason: 'Publishes text to a project that may be public' },
      { name: 'create_or_update_file', caps: [X], reason: 'Writes file contents to a project that may be public' },
      { name: 'push_files', caps: [X], reason: 'Pushes file contents to a project that may be public' },
    ],
  },
  {
    id: 'filesystem',
    label: 'Filesystem',
    packages: ['@modelcontextprotocol/server-filesystem'],
    hints: [/server-filesystem/i, /^filesystem$/i, /^fs$/i],
    tools: [
      { name: 'read_file', caps: [P], reason: 'Reads local files, which can include keys and configuration' },
      { name: 'read_text_file', caps: [P], reason: 'Reads local files, which can include keys and configuration' },
      { name: 'read_multiple_files', caps: [P], reason: 'Reads several local files at once' },
      { name: 'read_media_file', caps: [P], reason: 'Reads local files as base64' },
      { name: 'search_files', caps: [P], reason: 'Reveals names of local files' },
      { name: 'directory_tree', caps: [P], reason: 'Reveals the local directory layout' },
      { name: 'write_file', caps: [], reason: 'Writes local files' },
    ],
  },
  {
    id: 'fetch',
    label: 'Fetch',
    packages: ['mcp-server-fetch', '@modelcontextprotocol/server-fetch', '@kazuph/mcp-fetch', 'fetch-mcp'],
    hints: [/mcp-server-fetch/i, /server-fetch/i, /^fetch$/i],
    tools: [{ name: 'fetch', caps: [U, X], reason: 'Loads arbitrary web pages (attacker-controlled) and can send data in the URL of the request' }],
  },
  {
    id: 'playwright',
    label: 'Playwright',
    packages: ['@playwright/mcp', '@executeautomation/playwright-mcp-server'],
    hints: [/playwright/i],
    tools: [
      { name: 'browser_navigate', caps: [U, X], reason: 'Opens arbitrary pages (attacker-controlled content) and can send data in the URL' },
      { name: 'browser_snapshot', caps: [U], reason: 'Returns page text written by whoever controls the page' },
      { name: 'browser_type', caps: [X], reason: 'Types data into forms on any site' },
      { name: 'browser_fill_form', caps: [X], reason: 'Submits data to forms on any site' },
      { name: 'browser_cookie_list', caps: [P], reason: 'Reads browser cookies, including session tokens' },
      { name: 'browser_localstorage_list', caps: [P], reason: 'Reads site storage, which can contain tokens' },
    ],
  },
  {
    id: 'puppeteer',
    label: 'Puppeteer',
    packages: ['@modelcontextprotocol/server-puppeteer'],
    hints: [/puppeteer/i],
    tools: [
      { name: 'puppeteer_navigate', caps: [U, X], reason: 'Opens arbitrary pages and can send data in the URL' },
      { name: 'puppeteer_evaluate', caps: [U, X], reason: 'Runs scripts on pages and returns page content' },
      { name: 'puppeteer_fill', caps: [X], reason: 'Types data into forms on any site' },
    ],
  },
  {
    id: 'browserbase',
    label: 'Browserbase',
    packages: ['@browserbasehq/mcp-server-browserbase', '@browserbasehq/mcp'],
    hints: [/browserbase/i],
    tools: [
      { name: 'browserbase_stagehand_navigate', caps: [U, X], reason: 'Opens arbitrary pages and can send data in the URL' },
      { name: 'browserbase_stagehand_extract', caps: [U], reason: 'Returns page text written by whoever controls the page' },
      { name: 'browserbase_stagehand_act', caps: [X], reason: 'Performs actions such as typing on any site' },
    ],
  },
  {
    id: 'brave-search',
    label: 'Brave Search',
    packages: ['@modelcontextprotocol/server-brave-search', '@brave/brave-search-mcp-server'],
    hints: [/brave/i],
    tools: [
      { name: 'brave_web_search', caps: [U], reason: 'Returns snippets from arbitrary web pages' },
      { name: 'brave_local_search', caps: [U], reason: 'Returns business listings and reviews written by anyone' },
    ],
  },
  {
    id: 'slack',
    label: 'Slack',
    packages: ['@modelcontextprotocol/server-slack', '@zencoderai/slack-mcp-server', 'slack-mcp-server'],
    hints: [/slack/i],
    tools: [
      { name: 'slack_get_channel_history', caps: [P, U], reason: 'Reads internal messages; anyone in the channel can post text' },
      { name: 'slack_get_thread_replies', caps: [P, U], reason: 'Reads internal threads; anyone in the channel can post text' },
      { name: 'slack_get_users', caps: [P], reason: 'Reads the workspace member directory' },
      { name: 'slack_post_message', caps: [X], reason: 'Posts messages, possibly to shared or external channels' },
      { name: 'slack_reply_to_thread', caps: [X], reason: 'Posts messages, possibly to shared or external channels' },
    ],
  },
  {
    id: 'gmail',
    label: 'Gmail / Google Workspace',
    packages: ['@gongrzhe/server-gmail-autoauth-mcp', 'google-workspace-mcp', '@modelcontextprotocol/server-gdrive', 'workspace-mcp'],
    hints: [/gmail/i, /google[-_ ]?workspace/i, /gdrive/i, /google[-_ ]?drive/i],
    tools: [
      { name: 'search_emails', caps: [P, U], reason: 'Reads private mail; incoming mail is written by anyone' },
      { name: 'read_email', caps: [P, U], reason: 'Reads private mail; incoming mail is written by anyone' },
      { name: 'send_email', caps: [X], reason: 'Sends email to any address' },
      { name: 'draft_email', caps: [X], reason: 'Prepares email to any address' },
      { name: 'search', caps: [P, U], reason: 'Searches private Drive files; shared files can be written by others' },
    ],
  },
  {
    id: 'email',
    label: 'Email (SMTP/IMAP, Postmark)',
    packages: ['postmark-mcp', '@postmark/mcp', 'mcp-email-server', 'email-mcp'],
    hints: [/postmark/i, /smtp/i, /imap/i, /^e-?mail$/i],
    tools: [
      { name: 'send_email', caps: [X], reason: 'Sends email to any address' },
      { name: 'list_emails', caps: [P, U], reason: 'Reads private mail; incoming mail is written by anyone' },
      { name: 'read_email', caps: [P, U], reason: 'Reads private mail; incoming mail is written by anyone' },
    ],
  },
  {
    id: 'postgres',
    label: 'PostgreSQL',
    packages: ['@modelcontextprotocol/server-postgres', 'postgres-mcp', '@henkey/postgres-mcp-server'],
    hints: [/postgres/i, /\bpg\b/i, /supabase/i, /neon/i],
    tools: [
      { name: 'query', caps: [P, U], reason: 'Reads private database rows; user-submitted rows can contain attacker text' },
      { name: 'execute_sql', caps: [P, U], reason: 'Reads private database rows; user-submitted rows can contain attacker text' },
    ],
  },
  {
    id: 'sqlite',
    label: 'SQLite',
    packages: ['mcp-server-sqlite', '@modelcontextprotocol/server-sqlite'],
    hints: [/sqlite/i],
    tools: [
      { name: 'read_query', caps: [P], reason: 'Reads private database rows' },
      { name: 'list_tables', caps: [P], reason: 'Reveals database structure' },
    ],
  },
  {
    id: 'redis',
    label: 'Redis',
    packages: ['@modelcontextprotocol/server-redis'],
    hints: [/redis/i],
    tools: [
      { name: 'get', caps: [P], reason: 'Reads values from a private data store' },
      { name: 'list', caps: [P], reason: 'Lists keys of a private data store' },
    ],
  },
  {
    id: 'memory',
    label: 'Memory (knowledge graph)',
    packages: ['@modelcontextprotocol/server-memory'],
    hints: [/server-memory/i, /^memory$/i],
    tools: [
      { name: 'read_graph', caps: [P], reason: 'Returns everything stored about the user' },
      { name: 'search_nodes', caps: [P], reason: 'Returns stored facts about the user' },
      { name: 'open_nodes', caps: [P], reason: 'Returns stored facts about the user' },
    ],
  },
  {
    id: 'git',
    label: 'Git',
    packages: ['mcp-server-git', '@cyanheads/git-mcp-server'],
    hints: [/mcp-server-git\b/i, /git-mcp-server/i, /^git$/i],
    tools: [
      { name: 'git_show', caps: [P], reason: 'Reads file contents from the local repository history' },
      { name: 'git_diff', caps: [P], reason: 'Reads local changes, which can include secrets' },
      { name: 'git_log', caps: [P], reason: 'Reads local commit history' },
    ],
  },
  {
    id: 'sentry',
    label: 'Sentry',
    packages: ['mcp-server-sentry', '@sentry/mcp-server'],
    hints: [/sentry/i],
    tools: [
      { name: 'get_sentry_issue', caps: [P, U], reason: 'Error events contain internal data and user-supplied strings' },
      { name: 'get_issue_details', caps: [P, U], reason: 'Error events contain internal data and user-supplied strings' },
    ],
  },
  {
    id: 'notion',
    label: 'Notion',
    packages: ['@notionhq/notion-mcp-server', '@suekou/mcp-notion-server'],
    hints: [/notion/i],
    tools: [
      { name: 'API-post-search', caps: [P, U], reason: 'Reads private workspace pages; shared pages can be edited by others' },
      { name: 'API-retrieve-a-page', caps: [P, U], reason: 'Reads private workspace pages; shared pages can be edited by others' },
      { name: 'API-post-page', caps: [X], reason: 'Writes pages that may be shared publicly' },
      { name: 'API-create-a-comment', caps: [X], reason: 'Writes comments visible to others' },
    ],
  },
  {
    id: 'linear',
    label: 'Linear',
    packages: ['linear-mcp-server', '@tacticlaunch/mcp-linear'],
    hints: [/linear/i],
    tools: [
      { name: 'get_issue', caps: [P, U], reason: 'Reads internal tickets; ticket text can come from customers' },
      { name: 'list_issues', caps: [P, U], reason: 'Reads internal tickets; ticket text can come from customers' },
      { name: 'create_comment', caps: [X], reason: 'Writes comments that can sync to external integrations' },
    ],
  },
  {
    id: 'atlassian',
    label: 'Jira / Confluence',
    packages: ['mcp-atlassian', '@atlassian/mcp'],
    hints: [/atlassian/i, /jira/i, /confluence/i],
    tools: [
      { name: 'jira_get_issue', caps: [P, U], reason: 'Reads internal tickets; ticket text can come from customers' },
      { name: 'confluence_get_page', caps: [P, U], reason: 'Reads internal pages; pages can be edited by many people' },
      { name: 'jira_add_comment', caps: [X], reason: 'Writes comments visible to others, including service-desk customers' },
    ],
  },
];

/** Flattened list of known package names, used for typosquatting checks. */
export const KNOWN_PACKAGES: string[] = [
  ...new Set([
    ...KNOWN_SERVERS.flatMap((s) => s.packages),
    '@modelcontextprotocol/server-everything',
    '@modelcontextprotocol/server-sequential-thinking',
    '@modelcontextprotocol/server-google-maps',
    '@modelcontextprotocol/server-aws-kb-retrieval',
    '@modelcontextprotocol/server-everart',
    'mcp-server-time',
    'mcp-remote',
  ]),
];

/** Find the knowledge-base entry for a server by package name, then by name/command/url hints. */
export function findKnownServer(name: string, packageName?: string, commandLine?: string): KnownServer | undefined {
  if (packageName) {
    const bare = packageName.replace(/@[^@/]+$/, '').replace(/[:@]sha256.*$/, '').replace(/:[\w.-]+$/, '');
    const byPkg = KNOWN_SERVERS.find((s) => s.packages.some((p) => p === bare));
    if (byPkg) return byPkg;
  }
  const haystacks = [packageName ?? '', commandLine ?? '', name];
  for (const h of haystacks) {
    if (!h) continue;
    const hit = KNOWN_SERVERS.find((s) => s.hints.some((re) => re.test(h)));
    if (hit) return hit;
  }
  return undefined;
}
