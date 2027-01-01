import { asyncRoute, asyncRouter } from '../utils/async-route';
import { authenticateScim } from '../middlewares/scim-auth';
import { rateLimitMiddleware } from '../middlewares/rate-limit';
import { requireWritableControlPlane } from '../middlewares/read-only-mode';
import {
  scimCreateGroup,
  scimCreateUser,
  scimDeleteGroup,
  scimDeleteUser,
  scimGetGroup,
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
const writable = requireWritableControlPlane as any;

// All of SCIM together, for each client address. Directories send up to 25 requests per second.
router.use(asyncRoute(rateLimitMiddleware(1500, '60s', 'scim') as any));
router.use(asyncRoute(authenticateScim));

router.get('/ServiceProviderConfig', scimServiceProviderConfig);
router.get('/ResourceTypes', scimResourceTypes);
router.get('/Schemas', scimSchemas);

router.get('/Users', scimListUsers);
router.post('/Users', writable, scimCreateUser);
router.get('/Users/:id', scimGetUser);
router.put('/Users/:id', writable, scimReplaceUser);
router.patch('/Users/:id', writable, scimPatchUser);
router.delete('/Users/:id', writable, scimDeleteUser);

router.get('/Groups', scimListGroups);
router.post('/Groups', writable, scimCreateGroup);
router.get('/Groups/:id', scimGetGroup);
router.put('/Groups/:id', writable, scimReplaceGroup);
router.patch('/Groups/:id', writable, scimPatchGroup);
router.delete('/Groups/:id', writable, scimDeleteGroup);

export default router;
