// apps/api/src/controllers/index.ts
// Barrel export — one import for all controllers

import { Request, Response } from 'express';

export const healthController = (_req: Request, res: Response): void => {
  res.status(200).json({ status: 'OK' });
};

// Re-export domain controllers
export * from './auth.controller';
export * from './secrets.controller';
export * from './organizations.controller';
export * from './machine-identity.controller';
