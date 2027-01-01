/** Audit entries only store the ids of actors. This finds what people call them. */

import prisma from '../lib/prisma';

export interface Actor {
  tenantId: string | null;
  actorId: string | null;
  actorType: string;
}

const ID = /^(?:scim:)?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;
const idOf = (actorId: string | null): string => ID.exec(actorId ?? '')?.[1] ?? '';

/**
 * The address of a person, or the name of a passport, workload or SCIM token. That says what it is,
 * because whoever creates one could give it the address of somebody else. Null for deleted ones.
 */
export async function findActorNames(actors: Actor[]): Promise<(actor: Actor) => string | null> {
  const idsOf = (type: string) => [
    ...new Set(actors.filter(({ actorType, actorId }) => actorType === type && idOf(actorId)).map(({ actorId }) => idOf(actorId))),
  ];
  const tenantId = { in: [...new Set(actors.flatMap(actor => actor.tenantId ?? []))] };
  const named = (type: string) => ({ where: { tenantId, id: { in: idsOf(type) } }, select: { id: true, name: true } });
  const [people, passports, workloads, directories] = await Promise.all([
    prisma.user.findMany({ where: { id: { in: idsOf('USER') } }, select: { id: true, email: true } }),
    prisma.machineIdentity.findMany(named('MACHINE_IDENTITY')),
    prisma.federatedCredentialPolicy.findMany(named('MACHINE_IDENTITY')),
    prisma.scimToken.findMany(named('SCIM')),
  ]);
  const names = new Map([
    ...people.map(({ id, email }) => [id, email] as const),
    ...passports.map(({ id, name }) => [id, `Passport: ${name}`] as const),
    ...workloads.map(({ id, name }) => [id, `Workload: ${name}`] as const),
    ...directories.map(({ id, name }) => [id, `Directory: ${name}`] as const),
  ]);
  return ({ actorId, actorType }) =>
    (actorType !== 'SYSTEM' && names.get(idOf(actorId))) || (actorId?.includes('@') ? actorId : null);
}
