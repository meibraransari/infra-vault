export interface ScopeOption {
  value: string;
  label: string;
  description: string;
  group: string;
}

export interface ScopeEnvironment {
  slug: string;
  name?: string;
  icon?: string;
}

const EVERYWHERE = 'All Environments (including new ones)';

/** The scopes a passport or a workload can get, for the environments that exist. */
export function listScopeOptions(environments: ScopeEnvironment[], selected: string[] = []): ScopeOption[] {
  const options: ScopeOption[] = [
    { value: '*:read', label: '*:read', description: 'Read secrets across all environments', group: EVERYWHERE },
    { value: '*:write', label: '*:write', description: 'Write & rotate secrets across all environments', group: EVERYWHERE },
    { value: '*:*', label: '*:*', description: 'Full read & write access across all environments', group: EVERYWHERE },
  ];
  const seen = new Set<string>();
  for (const { slug, name, icon } of environments) {
    if (!slug || seen.has(slug)) continue;
    seen.add(slug);
    const title = name ? `${icon ? `${icon} ` : ''}${name}` : slug;
    const group = `${title} (${slug})`;
    options.push(
      { value: `${slug}:read`, label: `${slug}:read`, description: `Read secrets in ${title}`, group },
      { value: `${slug}:write`, label: `${slug}:write`, description: `Write & rotate secrets in ${title}`, group },
      { value: `${slug}:*`, label: `${slug}:*`, description: `Full read & write in ${title}`, group },
    );
  }
  for (const value of selected) {
    if (!options.some(option => option.value === value)) options.push(customScope(value));
  }
  return options;
}

const customScope = (value: string): ScopeOption => ({
  value,
  label: value,
  description: 'Custom environment:action scope',
  group: 'Custom Scopes',
});

/** What somebody typed, if it is a scope the API accepts. */
export function parseCustomScope(typed: string): ScopeOption | null {
  const value = typed.trim();
  return /^(\*|[a-zA-Z0-9][\w-]*):(read|write|\*)$/.test(value) ? customScope(value) : null;
}
