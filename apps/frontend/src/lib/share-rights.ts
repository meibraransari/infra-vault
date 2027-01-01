/**
 * What somebody can hand out: never more than they may do themselves. The server checks the same, and
 * records every attempt beyond it as a refused access. To take a share back, `canShare` is enough.
 */

import type { ProjectSummary } from './api';

type ProjectRights = Pick<ProjectSummary, 'canShare' | 'canReveal' | 'canEdit' | 'allowedEnvironments'>;

export const mayGiveShares = (project?: ProjectRights | null): boolean => Boolean(project?.canShare && project.canReveal);

/** Somebody who is limited to some environments cannot open the other ones to somebody else. */
export const mayShareWholeProject = (project?: ProjectRights | null): boolean =>
  mayGiveShares(project) && !project?.allowedEnvironments?.length;

export const listShareLevels = (mayEdit?: boolean): Array<{ value: 'READ' | 'WRITE'; label: string }> => [
  { value: 'READ', label: '👁️ Read-Only' },
  ...(mayEdit ? [{ value: 'WRITE' as const, label: '✏️ Read & Write' }] : []),
];
