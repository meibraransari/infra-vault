import express from 'express';
import { healthController } from '../controllers';

import authRoutes from './auth';
import secretsRoutes from './secrets';
import orgRoutes from './organizations';
import machineIdentityRoutes from './machine-identities';
import projectRoutes from './projects';
import vaultRoutes from './vault';
import shareRoutes from './shares';
import publicRoutes from './public';
import systemSettingsRoutes from './system-settings';
import recycleBinRoutes from './recycle-bin';
import transferRoutes from './transfers';
import federationRoutes from './federation';
import scimRoutes from './scim';

const router = express.Router();

router.use('/auth', authRoutes);
router.use('/secrets', secretsRoutes);
router.use('/identities', machineIdentityRoutes);
router.use('/projects', projectRoutes);
router.use('/vault', vaultRoutes);
router.use('/shares', shareRoutes);
router.use('/public', publicRoutes);
router.use('/system-settings', systemSettingsRoutes);
router.use('/recycle-bin', recycleBinRoutes);
router.use('/transfers', transferRoutes);
router.use('/federation', federationRoutes);
router.use('/scim/v2', scimRoutes);
router.use('/', orgRoutes);

// Health check endpoint
router.get('/health', healthController as any);

export default router;
