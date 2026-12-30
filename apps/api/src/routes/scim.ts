import { asyncRouter } from '../utils/async-route';
import { authenticateScim } from '../middlewares/scim-auth';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  scimCreateGroup,
  scimCreateUser,
  scimDeleteGroup,
  scimDeleteUser,
  scimGetUser,
  scimListGroups,
  scimListUsers,
  scimPatchGroup,
  scimPatchUser,
  scimReplaceGroup,
  scimReplaceUser,
  scimResourceTypes,
  scimSchemas,
  scimServiceProviderConfig,
} from '../controllers/scim.controller';

const router = asyncRouter();

router.use(authenticateScim);
router.use(rateLimitMiddleware(120, '60s') as any);

router.get('/ServiceProviderConfig', scimServiceProviderConfig);
router.get('/ResourceTypes', scimResourceTypes);
router.get('/Schemas', scimSchemas);

router.get('/Users', scimListUsers);
router.post('/Users', requireWritableControlPlane as any, scimCreateUser);
router.get('/Users/:id', scimGetUser);
router.put('/Users/:id', requireWritableControlPlane as any, scimReplaceUser);
router.patch('/Users/:id', requireWritableControlPlane as any, scimPatchUser);
router.delete('/Users/:id', requireWritableControlPlane as any, scimDeleteUser);

router.get('/Groups', scimListGroups);
router.post('/Groups', requireWritableControlPlane as any, scimCreateGroup);
router.put('/Groups/:id', requireWritableControlPlane as any, scimReplaceGroup);
router.patch('/Groups/:id', requireWritableControlPlane as any, scimPatchGroup);
router.delete('/Groups/:id', requireWritableControlPlane as any, scimDeleteGroup);

export default router;
