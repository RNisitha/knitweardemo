import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';

const BOOTSTRAP_ADMIN_EMAIL = 'nisithaweb@gmail.com';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId: string | undefined;
    email: string | null | undefined;
    emailVerified: boolean | undefined;
    isAnonymous: boolean | undefined;
    tenantId: string | null | undefined;
    providerInfo: Array<{
      providerId: string;
      displayName: string | null;
      email: string | null;
      photoUrl: string | null;
    }>;
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errMsg = error instanceof Error ? error.message : String(error);
  const errInfo: FirestoreErrorInfo = {
    error: errMsg,
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData.map((provider) => ({
          providerId: provider.providerId,
          displayName: provider.displayName,
          email: provider.email,
          photoUrl: provider.photoURL,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error:', JSON.stringify(errInfo));
  if (errMsg.includes('Quota exceeded')) {
    throw new Error(
      `Firestore daily free-tier quota exceeded. Quota resets at midnight Pacific. (${errMsg})`
    );
  }
  throw new Error(JSON.stringify(errInfo));
}

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);
const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration (client is offline).');
    }
  }
}

void testConnection();

export interface StoreUser {
  uid: string;
  email: string;
  displayName: string;
  photoURL: string;
  emailVerified: boolean;
}

export interface ProductVariantInput {
  key: string;
  label: string;
  tone: string | null;
  price: number;
  stock: number;
}

export interface ProductRecord {
  id: string;
  name: string;
  category: 'sweaters' | 'cardigans' | 'accessories' | 'care';
  price: number;
  compareAt: number | null;
  axis: string;
  variants: ProductVariantInput[];
  photoVariant: string;
  rating: number;
  reviews: number;
  isNew: boolean;
  featured: number;
  moods: string[];
  description: string;
  details: string[];
  care: string;
  image: string;
  specimen: { shape: string; pattern: string; gauge: string };
  alt: string;
  archived: boolean;
  updatedAt?: unknown;
}

export interface OrderRecord {
  id?: string;
  orderNumber: string;
  customerUid: string;
  email: string;
  firstName: string;
  lastName: string;
  phone: string;
  address1: string;
  address2: string;
  city: string;
  state: string;
  zip: string;
  methodId: 'standard' | 'express' | 'courier';
  methodName: string;
  arrivalDate: string;
  lines: Array<{
    productId: string;
    productName: string;
    variantKey: string;
    variantLabel: string;
    unitPrice: number;
    qty: number;
    lineTotal: number;
  }>;
  subtotal: number;
  promoCode: string;
  discount: number;
  shipping: number;
  tax: number;
  total: number;
  status: 'pending' | 'knitting' | 'shipped' | 'delivered' | 'cancelled';
  createdAt?: unknown;
  updatedAt?: unknown;
}

export interface PromoRecord {
  code: string;
  type: 'percent';
  value: number;
  label: string;
  active: boolean;
  updatedAt?: unknown;
}

export interface SubscriberRecord {
  id?: string;
  email: string;
  source: 'letter' | 'checkout' | 'restock';
  productId: string;
  variantKey: string;
  createdAt?: unknown;
}

let authReady = false;
let currentUser: User | null = null;
let cachedIsAdmin = false;
const authListeners = new Set<(state: { ready: boolean; user: StoreUser | null; isAdmin: boolean }) => void>();

function toStoreUser(user: User | null): StoreUser | null {
  if (!user) return null;
  return {
    uid: user.uid,
    email: user.email || '',
    displayName: user.displayName || user.email || 'Admin',
    photoURL: user.photoURL || '',
    emailVerified: Boolean(user.emailVerified),
  };
}

async function resolveIsAdmin(user: User | null): Promise<boolean> {
  if (!user) return false;
  if (user.email === BOOTSTRAP_ADMIN_EMAIL && user.emailVerified) {
    return true;
  }
  try {
    const snap = await getDoc(doc(db, 'admins', user.uid));
    return snap.exists();
  } catch {
    return false;
  }
}

function notifyAuthListeners(): void {
  const payload = {
    ready: authReady,
    user: toStoreUser(currentUser),
    isAdmin: cachedIsAdmin,
  };
  for (const listener of authListeners) {
    try {
      listener(payload);
    } catch (err) {
      console.error('Auth listener error:', err);
    }
  }
}

onAuthStateChanged(auth, async (user) => {
  currentUser = user;
  cachedIsAdmin = await resolveIsAdmin(user);
  authReady = true;
  notifyAuthListeners();
});

function sanitizeId(raw: string, fallbackPrefix: string): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  if (cleaned.length >= 1) return cleaned;
  return `${fallbackPrefix}-${Date.now().toString(36)}`;
}

function clampStr(val: unknown, maxLen: number): string {
  return String(val ?? '').trim().slice(0, maxLen);
}

function clampInt(val: unknown, min: number, max: number, fallback: number): number {
  const n = Math.round(Number(val));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function buildSafeProductPayload(input: Partial<ProductRecord> & { id: string }): Omit<ProductRecord, 'updatedAt'> {
  const id = sanitizeId(input.id, 'kk');
  const price = clampInt(input.price, 100, 500000, 1000);
  const rawCompareAt = input.compareAt;
  const compareAt =
    rawCompareAt !== null && rawCompareAt !== undefined && Number(rawCompareAt) >= price
      ? clampInt(rawCompareAt, price, 1000000, price)
      : null;

  const variantsRaw = Array.isArray(input.variants) && input.variants.length > 0
    ? input.variants.slice(0, 12)
    : [{ key: 'moss', label: 'Moss', tone: 'moss', price, stock: 10 }];

  const variants: ProductVariantInput[] = variantsRaw.map((v, idx) => ({
    key: sanitizeId(String(v.key || `v-${idx + 1}`), 'var'),
    label: clampStr(v.label || `Option ${idx + 1}`, 48) || `Option ${idx + 1}`,
    tone: v.tone ? clampStr(v.tone, 24) : null,
    price: clampInt(v.price ?? price, 100, 500000, price),
    stock: clampInt(v.stock ?? 0, 0, 9999, 0),
  }));

  const allowedCats = ['sweaters', 'cardigans', 'accessories', 'care'] as const;
  const cat = allowedCats.includes(input.category as typeof allowedCats[number])
    ? (input.category as typeof allowedCats[number])
    : 'sweaters';

  const photoVariant = variants.some((v) => v.key === input.photoVariant)
    ? String(input.photoVariant)
    : variants[0].key;

  const ratingNum = Number(input.rating);
  const rating = Number.isFinite(ratingNum) ? Math.max(0, Math.min(5, Number(ratingNum.toFixed(1)))) : 4.8;

  const spec = input.specimen || { shape: 'crewneck', pattern: 'rib', gauge: '5 GG · WOOL' };

  return {
    id,
    name: clampStr(input.name, 140) || 'Untitled Piece',
    category: cat,
    price,
    compareAt,
    axis: clampStr(input.axis || 'Colour', 40) || 'Colour',
    variants,
    photoVariant,
    rating,
    reviews: clampInt(input.reviews, 0, 1000000, 0),
    isNew: Boolean(input.isNew),
    featured: clampInt(input.featured, 0, 9999, 99),
    moods: Array.isArray(input.moods)
      ? input.moods.slice(0, 10).map((m) => clampStr(m, 32)).filter(Boolean)
      : [],
    description: clampStr(input.description, 2000),
    details: Array.isArray(input.details)
      ? input.details.slice(0, 10).map((d) => clampStr(d, 240)).filter(Boolean)
      : [],
    care: clampStr(input.care, 1000),
    image: clampStr(input.image || 'svg:custom', 500) || 'svg:custom',
    specimen: {
      shape: clampStr(spec.shape || 'crewneck', 32) || 'crewneck',
      pattern: clampStr(spec.pattern || 'rib', 32) || 'rib',
      gauge: clampStr(spec.gauge || '5 GG · WOOL', 48) || '5 GG · WOOL',
    },
    alt: clampStr(input.alt || input.name, 500) || 'Keepers Knitwear piece',
    archived: Boolean(input.archived),
  };
}

export const keepersFirebase = {
  getAuthSnapshot() {
    return {
      ready: authReady,
      user: toStoreUser(currentUser),
      isAdmin: cachedIsAdmin,
    };
  },

  onAuthChange(cb: (state: { ready: boolean; user: StoreUser | null; isAdmin: boolean }) => void): () => void {
    authListeners.add(cb);
    if (authReady) {
      cb(this.getAuthSnapshot());
    }
    return () => {
      authListeners.delete(cb);
    };
  },

  async signInWithGoogle(): Promise<{ user: StoreUser | null; isAdmin: boolean }> {
    const result = await signInWithPopup(auth, googleProvider);
    currentUser = result.user;
    cachedIsAdmin = await resolveIsAdmin(result.user);
    authReady = true;
    notifyAuthListeners();
    return { user: toStoreUser(result.user), isAdmin: cachedIsAdmin };
  },

  async signOutAdmin(): Promise<void> {
    await signOut(auth);
    currentUser = null;
    cachedIsAdmin = false;
    notifyAuthListeners();
  },

  async fetchPublicCatalog(): Promise<{ products: ProductRecord[]; promos: PromoRecord[] }> {
    let products: ProductRecord[] = [];
    let promos: PromoRecord[] = [];
    try {
      const prodSnap = await getDocs(query(collection(db, 'products'), limit(100)));
      products = prodSnap.docs.map((d) => d.data() as ProductRecord);
    } catch (error) {
      console.warn('Catalog override sync skipped:', error);
    }
    try {
      const promoSnap = await getDocs(query(collection(db, 'promos'), limit(50)));
      promos = promoSnap.docs.map((d) => d.data() as PromoRecord);
    } catch (error) {
      console.warn('Promo sync skipped:', error);
    }
    return { products, promos };
  },

  async submitOrder(rawOrder: Omit<OrderRecord, 'id' | 'customerUid' | 'status' | 'createdAt' | 'updatedAt'>): Promise<string> {
    const orderNumber = clampStr(rawOrder.orderNumber, 24);
    const orderId = sanitizeId(`${orderNumber}-${Math.random().toString(36).slice(2, 7)}`, 'KK');
    const path = `orders/${orderId}`;
    const customerUid = currentUser ? currentUser.uid : 'guest';
    const methodId =
      rawOrder.methodId === 'express' || rawOrder.methodId === 'courier'
        ? rawOrder.methodId
        : 'standard';

    const payload = {
      orderNumber,
      customerUid,
      email: clampStr(rawOrder.email, 160),
      firstName: clampStr(rawOrder.firstName, 80),
      lastName: clampStr(rawOrder.lastName, 80),
      phone: clampStr(rawOrder.phone, 40),
      address1: clampStr(rawOrder.address1, 160),
      address2: clampStr(rawOrder.address2, 160),
      city: clampStr(rawOrder.city, 100),
      state: clampStr(rawOrder.state, 10),
      zip: clampStr(rawOrder.zip, 20),
      methodId,
      methodName: clampStr(rawOrder.methodName, 60) || 'Standard',
      arrivalDate: clampStr(rawOrder.arrivalDate, 60) || '4–6 business days',
      lines: (rawOrder.lines || []).slice(0, 50).map((l) => ({
        productId: clampStr(l.productId, 64),
        productName: clampStr(l.productName, 140),
        variantKey: clampStr(l.variantKey, 64),
        variantLabel: clampStr(l.variantLabel, 64),
        unitPrice: clampInt(l.unitPrice, 0, 500000, 0),
        qty: clampInt(l.qty, 1, 99, 1),
        lineTotal: clampInt(l.lineTotal, 0, 10000000, 0),
      })),
      subtotal: clampInt(rawOrder.subtotal, 0, 10000000, 0),
      promoCode: clampStr(rawOrder.promoCode, 24),
      discount: clampInt(rawOrder.discount, 0, 10000000, 0),
      shipping: clampInt(rawOrder.shipping, 0, 50000, 0),
      tax: clampInt(rawOrder.tax, 0, 2000000, 0),
      total: clampInt(rawOrder.total, 0, 12000000, 0),
      status: 'pending' as const,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };

    try {
      await setDoc(doc(db, 'orders', orderId), payload);
      return orderId;
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, path);
    }
  },

  async submitSubscriber(
    email: string,
    source: 'letter' | 'checkout' | 'restock',
    productId = '',
    variantKey = ''
  ): Promise<void> {
    const cleanEmail = clampStr(email, 160).toLowerCase();
    const subId = sanitizeId(`sub-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, 'sub');
    const path = `subscribers/${subId}`;
    try {
      await setDoc(doc(db, 'subscribers', subId), {
        email: cleanEmail,
        source,
        productId: clampStr(productId, 64),
        variantKey: clampStr(variantKey, 64),
        createdAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, path);
    }
  },

  async adminFetchAll(): Promise<{
    orders: OrderRecord[];
    products: ProductRecord[];
    promos: PromoRecord[];
    subscribers: SubscriberRecord[];
  }> {
    if (!cachedIsAdmin) {
      throw new Error('Admin privileges required.');
    }

    let orders: OrderRecord[] = [];
    let products: ProductRecord[] = [];
    let promos: PromoRecord[] = [];
    let subscribers: SubscriberRecord[] = [];

    try {
      const ordSnap = await getDocs(
        query(collection(db, 'orders'), orderBy('createdAt', 'desc'), limit(100))
      );
      orders = ordSnap.docs.map((d) => ({ id: d.id, ...(d.data() as OrderRecord) }));
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'orders');
    }

    try {
      const prodSnap = await getDocs(query(collection(db, 'products'), limit(100)));
      products = prodSnap.docs.map((d) => d.data() as ProductRecord);
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'products');
    }

    try {
      const promoSnap = await getDocs(query(collection(db, 'promos'), limit(50)));
      promos = promoSnap.docs.map((d) => d.data() as PromoRecord);
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'promos');
    }

    try {
      const subSnap = await getDocs(
        query(collection(db, 'subscribers'), orderBy('createdAt', 'desc'), limit(100))
      );
      subscribers = subSnap.docs.map((d) => ({ id: d.id, ...(d.data() as SubscriberRecord) }));
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, 'subscribers');
    }

    return { orders, products, promos, subscribers };
  },

  async adminSaveProduct(productInput: Partial<ProductRecord> & { id: string }): Promise<ProductRecord> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const safe = buildSafeProductPayload(productInput);
    const path = `products/${safe.id}`;
    try {
      await setDoc(doc(db, 'products', safe.id), {
        ...safe,
        updatedAt: serverTimestamp(),
      });
      return safe;
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, path);
    }
  },

  async adminDeleteProduct(productId: string): Promise<void> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const id = sanitizeId(productId, 'kk');
    const path = `products/${id}`;
    try {
      await deleteDoc(doc(db, 'products', id));
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, path);
    }
  },

  async adminUpdateOrderStatus(
    orderId: string,
    status: 'pending' | 'knitting' | 'shipped' | 'delivered' | 'cancelled'
  ): Promise<void> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const id = sanitizeId(orderId, 'KK');
    const path = `orders/${id}`;
    try {
      await updateDoc(doc(db, 'orders', id), {
        status,
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, path);
    }
  },

  async adminSavePromo(promo: {
    code: string;
    value: number;
    label: string;
    active: boolean;
  }): Promise<PromoRecord> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const code = clampStr(promo.code, 24).toUpperCase().replace(/[^A-Z0-9_-]/g, '');
    if (code.length < 2) {
      throw new Error('Promo code must be at least 2 alphanumeric characters.');
    }
    const payload: PromoRecord = {
      code,
      type: 'percent',
      value: clampInt(promo.value, 1, 90, 10),
      label: clampStr(promo.label || `${promo.value}% off your order`, 120),
      active: Boolean(promo.active),
    };
    const path = `promos/${code}`;
    try {
      await setDoc(doc(db, 'promos', code), {
        ...payload,
        updatedAt: serverTimestamp(),
      });
      return payload;
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, path);
    }
  },

  async adminDeletePromo(code: string): Promise<void> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const id = sanitizeId(code.toUpperCase(), 'PROMO');
    const path = `promos/${id}`;
    try {
      await deleteDoc(doc(db, 'promos', id));
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, path);
    }
  },

  async adminDeleteSubscriber(subId: string): Promise<void> {
    if (!cachedIsAdmin) throw new Error('Admin privileges required.');
    const id = sanitizeId(subId, 'sub');
    const path = `subscribers/${id}`;
    try {
      await deleteDoc(doc(db, 'subscribers', id));
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, path);
    }
  },
};

declare global {
  interface Window {
    __KEEPERS_FB__?: typeof keepersFirebase;
  }
}

window.__KEEPERS_FB__ = keepersFirebase;
window.dispatchEvent(new CustomEvent('keepers:firebase-ready', { detail: keepersFirebase }));

if (import.meta.env.DEV && typeof window !== 'undefined' && 'serviceWorker' in navigator) {
  const hadController = Boolean(navigator.serviceWorker.controller);
  navigator.serviceWorker
    .getRegistrations()
    .then(async (regs) => {
      if (regs.length === 0) return;
      await Promise.all(regs.map((reg) => reg.unregister()));
      if ('caches' in window) {
        const keys = await caches.keys();
        await Promise.all(keys.map((k) => caches.delete(k)));
      }
      if (hadController) {
        window.location.reload();
      }
    })
    .catch(() => {});
}
