/**
 * WashDesk — Firebase Functions
 * Sécurité : chaque fonction appelée par un utilisateur vérifie son jeton Firebase
 * (Authorization: Bearer <idToken>) ; l'uid/email viennent du jeton, jamais du corps de la requête.
 * Les montants, plans et statuts de paiement sont calculés/validés côté serveur.
 */
const {onRequest} = require("firebase-functions/v2/https");
const {onSchedule} = require("firebase-functions/v2/scheduler");
const {defineSecret} = require("firebase-functions/params");
const admin = require("firebase-admin");
const logger = require("firebase-functions/logger");

admin.initializeApp();
const db = admin.firestore();
const STRIPE_SECRET = defineSecret("STRIPE_SECRET");
const STRIPE_WEBHOOK_SECRET = defineSecret("STRIPE_WEBHOOK_SECRET");

// Sites autorisés à appeler les fonctions depuis un navigateur
const ALLOWED_ORIGINS = ["https://washdesk.fr", "https://www.washdesk.fr", "https://cleancar-lyon.github.io"];
const CORS = ALLOWED_ORIGINS;

const PRICE_IDS = {
  basic: {
    monthly: "price_1Tfp6IEH7rZPN8slCifDc1DC",
    annual: "price_1TfpHhEH7rZPN8slcggSh0Sb"
  },
  pro: {
    monthly: "price_1TfpM9EH7rZPN8sl7ZX90zy7",
    annual: "price_1TfpL7EH7rZPN8sl0OEXss3z"
  },
  proplus: {
    monthly: "price_1TfpPZEH7rZPN8slml12rS3f",
    annual: "price_1TfjgtEH7rZPN8slphKQH5Ds"
  }
};

const PAID_PLANS = ["basic", "pro", "proplus"];

// ═══════════════════════════════════════
// OUTILS DE SÉCURITÉ
// ═══════════════════════════════════════
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// Vérifie le jeton Firebase de l'utilisateur connecté
async function requireUser(req) {
  const m = (req.headers.authorization || "").match(/^Bearer (.+)$/);
  if (!m) throw new HttpError(401, "Connexion requise");
  try {
    return await admin.auth().verifyIdToken(m[1]);
  } catch (e) {
    throw new HttpError(401, "Session expirée, reconnectez-vous");
  }
}

// Back-office : compte admin uniquement
const ADMIN_UIDS = ["pIcVcaUPvjSSWVphnsf2Sbk3Yms2"];
const ADMIN_EMAILS = ["lilian.bulliod.lb@gmail.com", "lilian.bulliod@icloud.com", "contact@cleancar-lyon.com"];
function isAdminToken(d) {
  if (ADMIN_UIDS.includes(d.uid)) return true;
  return d.email_verified === true && ADMIN_EMAILS.includes((d.email || "").toLowerCase());
}
async function isAdminRequest(req) {
  try { return isAdminToken(await requireUser(req)); } catch (e) { return false; }
}

// Les URL de retour (Stripe) doivent pointer vers nos propres sites
function safeUrl(url, fallbackPath) {
  try {
    const u = new URL(url);
    if (ALLOWED_ORIGINS.includes(u.origin)) return u.toString();
  } catch (e) { /* URL invalide */ }
  return "https://washdesk.fr/" + (fallbackPath || "dashboard.html");
}
function addParams(url, params) {
  const u = new URL(url);
  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  // {CHECKOUT_SESSION_ID} doit rester littéral pour Stripe
  return u.toString().replace(/%7BCHECKOUT_SESSION_ID%7D/g, "{CHECKOUT_SESSION_ID}");
}

// Enveloppe commune : méthode POST, erreurs propres, pas de détails internes renvoyés au client
function handler(fn) {
  return async (req, res) => {
    if (req.method !== "POST") return res.status(405).json({error: "Méthode non autorisée"});
    try {
      await fn(req, res);
    } catch (err) {
      if (err instanceof HttpError) return res.status(err.status).json({error: err.message});
      logger.error(err);
      res.status(500).json({error: "Erreur serveur, réessayez dans un instant"});
    }
  };
}

function isActiveStripeSub(p) {
  return !!p.stripeSubscriptionId && ["active", "trialing", "past_due", "canceling"].includes(p.subscriptionStatus);
}

// Désactive la page de réservation publique quand le compte n'est plus Pro+
async function disableBookingIfNotProPlus(uid, plan) {
  if (plan === "proplus") return;
  const ref = db.collection("reservations_config").doc(uid);
  const snap = await ref.get();
  if (snap.exists && snap.data().active) await ref.update({active: false, updatedAt: new Date().toISOString()});
}

// Retrouve le plan à partir du prix réellement facturé (fiable même après
// un changement de formule dans le portail Stripe, où les metadata ne bougent pas)
function planFromSubscription(sub) {
  const priceId = sub?.items?.data?.[0]?.price?.id;
  for (const [plan, prices] of Object.entries(PRICE_IDS)) {
    if (Object.values(prices).includes(priceId)) {
      return {plan, billing: prices.annual === priceId ? "annual" : "monthly"};
    }
  }
  return {plan: sub?.metadata?.plan || "basic", billing: sub?.metadata?.billing || "monthly"};
}
// Les API Stripe récentes ont déplacé current_period_end sur les items de l'abonnement
function periodEnd(sub) {
  const ts = sub?.current_period_end || sub?.items?.data?.[0]?.current_period_end || sub?.trial_end;
  return ts ? new Date(ts * 1000).toISOString() : null;
}

// Applique au profil l'état RÉEL d'un abonnement Stripe (même logique partout :
// webhook, retour de paiement, changement de formule)
const DEAD_STATUSES = ["canceled", "unpaid", "incomplete_expired"];
async function applySubscription(uid, sub) {
  const ref = db.collection("users_profiles").doc(uid);
  const profile = (await ref.get()).data() || {};
  const dead = DEAD_STATUSES.includes(sub.status);
  // Un ancien abonnement qui se termine ne doit pas écraser l'abonnement actuel
  if (dead && profile.stripeSubscriptionId && profile.stripeSubscriptionId !== sub.id) return profile.plan;
  // Paiement initial pas encore abouti (carte refusée / 3D Secure en cours) : on ne débloque rien
  if (sub.status === "incomplete") {
    await ref.set({stripeSubscriptionId: sub.id, subscriptionStatus: "incomplete", updatedAt: new Date().toISOString()}, {merge: true});
    return profile.plan || "starter";
  }
  const {plan, billing} = planFromSubscription(sub);
  const newPlan = dead ? "starter" : plan;
  const status = dead ? "canceled" : (sub.cancel_at_period_end || sub.cancel_at ? "canceling" : sub.status);
  await ref.set({
    plan: newPlan, billing: dead ? "free" : billing, pendingPlan: null,
    stripeSubscriptionId: sub.id, subscriptionStatus: status, hadTrial: true,
    trialEnd: sub.trial_end && !dead ? new Date(sub.trial_end * 1000).toISOString() : null,
    expiresAt: dead ? null : periodEnd(sub), codeUsed: null,
    planData: admin.firestore.FieldValue.delete(), updatedAt: new Date().toISOString()
  }, {merge: true});
  await disableBookingIfNotProPlus(uid, newPlan);
  return newPlan;
}

// ═══════════════════════════════════════
// ABONNEMENT WASHDESK — CHECKOUT
// ═══════════════════════════════════════
exports.createCheckoutSession = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const {plan, billing, successUrl, cancelUrl} = req.body || {};
  const period = billing === "annual" ? "annual" : "monthly";
  const priceId = PRICE_IDS[plan]?.[period];
  if (!priceId) throw new HttpError(400, "Formule invalide");

  const ref = db.collection("users_profiles").doc(user.uid);
  const profile = (await ref.get()).data() || {};
  if (isActiveStripeSub(profile)) {
    throw new HttpError(409, "Vous avez déjà un abonnement : changez de formule depuis « Gérer mon abonnement ».");
  }
  let customerId = profile.stripeCustomerId;
  if (!customerId) {
    const customer = await stripe.customers.create({email: user.email, metadata: {uid: user.uid}});
    customerId = customer.id;
    await ref.set({stripeCustomerId: customerId}, {merge: true});
  }
  const meta = {uid: user.uid, plan, billing: period};
  const subscriptionData = {metadata: meta};
  // Essai gratuit une seule fois par compte
  if (!profile.hadTrial) subscriptionData.trial_period_days = 14;
  const session = await stripe.checkout.sessions.create({
    customer: customerId,
    payment_method_types: ["card"],
    mode: "subscription",
    line_items: [{price: priceId, quantity: 1}],
    subscription_data: subscriptionData,
    success_url: addParams(safeUrl(successUrl), {stripe_success: "1", session_id: "{CHECKOUT_SESSION_ID}"}),
    cancel_url: addParams(safeUrl(cancelUrl), {stripe_cancel: "1"}),
    locale: "fr",
    allow_promotion_codes: true,
    metadata: meta
  });
  res.json({url: session.url, sessionId: session.id});
}));

// ═══════════════════════════════════════
// CHANGER DE FORMULE (abonné existant) ou RÉACTIVER une résiliation programmée
// ═══════════════════════════════════════
exports.changeSubscription = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const {plan, billing} = req.body || {};
  const period = billing === "annual" ? "annual" : "monthly";
  const priceId = PRICE_IDS[plan]?.[period];
  if (!priceId) throw new HttpError(400, "Formule invalide");
  const profile = (await db.collection("users_profiles").doc(user.uid).get()).data() || {};
  if (!isActiveStripeSub(profile)) throw new HttpError(404, "Aucun abonnement en cours à modifier");
  const sub = await stripe.subscriptions.retrieve(profile.stripeSubscriptionId);
  if (DEAD_STATUSES.includes(sub.status)) throw new HttpError(409, "Cet abonnement est terminé : choisissez une nouvelle formule");
  const item = sub.items.data[0];
  const params = {metadata: {...sub.metadata, uid: user.uid, plan, billing: period}};
  // Annule une résiliation programmée (les deux façons dont Stripe peut la stocker)
  if (sub.cancel_at_period_end) params.cancel_at_period_end = false;
  else if (sub.cancel_at) params.cancel_at = "";
  if (item.price.id !== priceId) {
    params.items = [{id: item.id, price: priceId}];
    // Montée en gamme : la différence est facturée tout de suite (au prorata).
    // Descente : le crédit est déduit des prochaines factures.
    const order = {basic: 1, pro: 2, proplus: 3};
    const cur = planFromSubscription(sub);
    const upgrade = order[plan] > order[cur.plan] || (order[plan] === order[cur.plan] && period === "annual");
    params.proration_behavior = sub.status === "trialing" ? "none" : (upgrade ? "always_invoice" : "create_prorations");
    if (upgrade && sub.status !== "trialing") params.payment_behavior = "error_if_incomplete";
  }
  let updated;
  try {
    updated = await stripe.subscriptions.update(sub.id, params);
  } catch (e) {
    if (e.type === "StripeCardError" || e.code === "card_declined") throw new HttpError(402, "Paiement refusé : mettez à jour votre carte dans « Gérer mon abonnement »");
    throw e;
  }
  const newPlan = await applySubscription(user.uid, updated);
  res.json({success: true, plan: newPlan, billing: period, status: updated.status});
}));

// ═══════════════════════════════════════
// PORTAIL CLIENT STRIPE (factures, carte, changement de formule, résiliation)
// ═══════════════════════════════════════
exports.createPortalSession = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const profile = (await db.collection("users_profiles").doc(user.uid).get()).data() || {};
  if (!profile.stripeCustomerId) throw new HttpError(404, "Aucun abonnement trouvé");
  const session = await stripe.billingPortal.sessions.create({
    customer: profile.stripeCustomerId,
    return_url: safeUrl((req.body || {}).returnUrl)
  });
  res.json({url: session.url});
}));

// ═══════════════════════════════════════
// RÉSILIER (fin de période)
// ═══════════════════════════════════════
exports.cancelSubscription = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const ref = db.collection("users_profiles").doc(user.uid);
  const {stripeSubscriptionId} = (await ref.get()).data() || {};
  if (!stripeSubscriptionId) throw new HttpError(404, "Abonnement introuvable");
  await stripe.subscriptions.update(stripeSubscriptionId, {cancel_at_period_end: true});
  await ref.update({subscriptionStatus: "canceling", updatedAt: new Date().toISOString()});
  res.json({success: true});
}));

// ═══════════════════════════════════════
// WEBHOOK STRIPE → FIRESTORE (signature vérifiée)
// ═══════════════════════════════════════
exports.stripeWebhook = onRequest(
  {secrets: ["STRIPE_SECRET", "STRIPE_WEBHOOK_SECRET"], cors: false},
  async (req, res) => {
    const stripe = require("stripe")(STRIPE_SECRET.value());
    let event;
    try {
      event = stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], STRIPE_WEBHOOK_SECRET.value());
    } catch (err) {
      logger.warn("Webhook signature invalide");
      return res.status(400).send("Webhook Error");
    }
    const obj = event.data.object;
    // Factures : depuis les versions récentes de l'API Stripe (votre webhook est en « dahlia »),
    // l'abonnement est dans parent.subscription_details et non plus dans invoice.subscription
    const subDetails = obj.parent?.subscription_details;
    if (obj.object === "invoice" && !obj.subscription && subDetails?.subscription) obj.subscription = subDetails.subscription;
    let uid = obj.metadata?.uid || subDetails?.metadata?.uid;
    if (!uid && obj.subscription) {
      try {
        const sub = await stripe.subscriptions.retrieve(obj.subscription);
        uid = sub.metadata?.uid;
      } catch (e) { /* ignoré */ }
    }
    if (!uid) return res.json({received: true});
    const ref = db.collection("users_profiles").doc(uid);
    const now = new Date().toISOString();
    try {
      switch (event.type) {
        case "checkout.session.completed":
          if (obj.mode === "subscription" && obj.subscription) {
            await applySubscription(uid, await stripe.subscriptions.retrieve(obj.subscription));
          } else if (obj.mode === "payment" && obj.metadata?.demandeId && obj.payment_status === "paid") {
            // Paiement d'une réservation : validé ici même si le client ferme la page avant le retour
            const dRef = db.collection("reservations_demandes").doc(obj.metadata.demandeId);
            const d = (await dRef.get()).data();
            if (d && d.paymentSessionId === obj.id && d.statut === "en_attente") {
              await dRef.update({statut: "payee", paidAt: now, montantPaye: obj.amount_total / 100});
            }
          }
          break;
        case "customer.subscription.created":
        case "customer.subscription.updated":
        case "customer.subscription.deleted":
        case "customer.subscription.resumed":
        case "customer.subscription.paused": {
          // Les événements Stripe peuvent arriver dans le désordre : on relit l'état actuel
          let sub = obj;
          try { sub = await stripe.subscriptions.retrieve(obj.id); } catch (e) { /* supprimé : on garde l'objet reçu */ }
          if (event.type === "customer.subscription.deleted" || event.type === "customer.subscription.paused" || sub.status === "paused") sub = {...sub, status: "canceled"};
          await applySubscription(uid, sub);
          break;
        }
        case "invoice.payment_failed": {
          const cur = (await ref.get()).data() || {};
          if (!obj.subscription || cur.stripeSubscriptionId === obj.subscription) {
            await ref.set({subscriptionStatus: "past_due", updatedAt: now}, {merge: true});
          }
          break;
        }
        case "invoice.paid":
          if (obj.subscription) await applySubscription(uid, await stripe.subscriptions.retrieve(obj.subscription));
          break;
        default:
          break;
      }
      res.json({received: true});
    } catch (err) {
      logger.error("Webhook processing error", err);
      res.status(500).json({error: "processing"});
    }
  }
);

// ═══════════════════════════════════════
// CODES D'ACCÈS (activés côté serveur : les codes ne sont plus lisibles par les utilisateurs)
// ═══════════════════════════════════════
exports.redeemAccessCode = onRequest({cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const code = String((req.body || {}).code || "").trim().toUpperCase();
  if (!/^[A-Z0-9-]{4,40}$/.test(code)) throw new HttpError(400, "Code invalide");
  const codeRef = db.collection("access_codes").doc(code);
  const profRef = db.collection("users_profiles").doc(user.uid);
  const result = await db.runTransaction(async (tx) => {
    const [cs, ps] = await Promise.all([tx.get(codeRef), tx.get(profRef)]);
    if (!cs.exists) throw new HttpError(404, "Code invalide ou inexistant");
    const c = cs.data();
    const p = ps.data() || {};
    if (!c.active) throw new HttpError(400, "Ce code a été désactivé");
    if (c.expiresAt && new Date(c.expiresAt) < new Date()) throw new HttpError(400, "Ce code a expiré");
    if (c.maxUses > 0 && (c.usedCount || 0) >= c.maxUses) throw new HttpError(400, "Ce code a déjà été utilisé le nombre maximum de fois");
    const usedBy = c.usedBy || [];
    if (usedBy.includes(user.uid) || usedBy.includes(user.email)) throw new HttpError(400, "Vous avez déjà utilisé ce code");
    if (!PAID_PLANS.includes(c.plan)) throw new HttpError(400, "Code mal configuré");
    if (isActiveStripeSub(p)) throw new HttpError(409, "Vous avez déjà un abonnement payant actif");
    const expiresAt = c.duree > 0 ? new Date(Date.now() + c.duree * 86400000).toISOString() : null;
    const now = new Date().toISOString();
    tx.set(profRef, {plan: c.plan, billing: "code", codeUsed: code, subscriptionStatus: "active", expiresAt,
      planData: {type: c.plan, activatedAt: now, expiresAt, billing: "code", codeUsed: code}, updatedAt: now}, {merge: true});
    tx.update(codeRef, {usedCount: (c.usedCount || 0) + 1, usedBy: usedBy.concat([user.uid])});
    return {plan: c.plan, expiresAt};
  });
  res.json({success: true, ...result});
}));

// ═══════════════════════════════════════
// STRIPE CONNECT (paiement en ligne de la page de réservation — Pro+)
// ═══════════════════════════════════════
async function setConnectPublic(uid, online) {
  // Info publique minimale lue par la page de réservation (aucune donnée sensible)
  await db.collection("connect_public").doc(uid).set({online: !!online, updatedAt: new Date().toISOString()});
}

exports.createConnectAccount = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const ref = db.collection("users_profiles").doc(user.uid);
  const profile = (await ref.get()).data() || {};
  if (profile.plan !== "proplus") throw new HttpError(403, "Le paiement en ligne est inclus dans le plan Pro+");
  let accountId = profile.stripeConnectAccountId;
  if (!accountId) {
    const account = await stripe.accounts.create({
      type: "express", email: user.email, country: "FR",
      capabilities: {card_payments: {requested: true}, transfers: {requested: true}},
      business_type: "individual", metadata: {uid: user.uid}
    });
    accountId = account.id;
    await ref.set({stripeConnectAccountId: accountId, stripeConnectStatus: "pending", updatedAt: new Date().toISOString()}, {merge: true});
  }
  const {returnUrl, refreshUrl} = req.body || {};
  const link = await stripe.accountLinks.create({
    account: accountId, type: "account_onboarding",
    return_url: safeUrl(returnUrl), refresh_url: safeUrl(refreshUrl)
  });
  res.json({url: link.url});
}));

exports.checkConnectStatus = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const ref = db.collection("users_profiles").doc(user.uid);
  const {stripeConnectAccountId} = (await ref.get()).data() || {};
  if (!stripeConnectAccountId) {
    await setConnectPublic(user.uid, false);
    return res.json({status: "not_connected"});
  }
  const account = await stripe.accounts.retrieve(stripeConnectAccountId);
  const status = account.charges_enabled && account.payouts_enabled ? "active" : "pending";
  await ref.set({stripeConnectStatus: status, updatedAt: new Date().toISOString()}, {merge: true});
  await setConnectPublic(user.uid, status === "active");
  res.json({status});
}));

exports.disconnectConnect = onRequest({cors: CORS}, handler(async (req, res) => {
  const user = await requireUser(req);
  await db.collection("users_profiles").doc(user.uid).set(
    {stripeConnectAccountId: null, stripeConnectStatus: "not_connected", updatedAt: new Date().toISOString()}, {merge: true});
  await setConnectPublic(user.uid, false);
  res.json({success: true});
}));

// Paiement d'une réservation : le MONTANT est calculé ici à partir de la formule
// enregistrée par le prestataire, jamais à partir de ce qu'envoie le navigateur.
exports.createConnectPayment = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const {demandeId, returnUrl} = req.body || {};
  if (typeof demandeId !== "string" || !/^[A-Za-z0-9]{10,40}$/.test(demandeId)) throw new HttpError(400, "Réservation invalide");
  const dRef = db.collection("reservations_demandes").doc(demandeId);
  const d = (await dRef.get()).data();
  if (!d) throw new HttpError(404, "Réservation introuvable");
  if (d.statut !== "en_attente") throw new HttpError(400, "Cette réservation n'est plus payable");
  if (Date.now() - new Date(d.createdAt).getTime() > 2 * 3600000) throw new HttpError(400, "Lien de paiement expiré, refaites la réservation");
  const [cfgSnap, profSnap] = await Promise.all([
    db.collection("reservations_config").doc(d.uid).get(),
    db.collection("users_profiles").doc(d.uid).get()
  ]);
  const cfg = cfgSnap.data() || {};
  const prof = profSnap.data() || {};
  if (!cfg.active || prof.plan !== "proplus" || prof.stripeConnectStatus !== "active" || !prof.stripeConnectAccountId) {
    throw new HttpError(400, "Le paiement en ligne n'est pas disponible pour ce prestataire");
  }
  const formule = (cfg.formules || []).find((f) => String(f.id) === String(d.formuleId));
  const amount = Math.round(Number(formule?.prixTTC) * 100);
  if (!formule || !Number.isFinite(amount) || amount < 100 || amount > 1000000) throw new HttpError(400, "Prix de la prestation invalide");
  const base = safeUrl(returnUrl, "reservation.html");
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    payment_method_types: ["card"],
    line_items: [{price_data: {currency: "eur", product_data: {name: String(formule.nom || "Prestation").slice(0, 120)}, unit_amount: amount}, quantity: 1}],
    customer_email: typeof d.email === "string" && d.email.includes("@") ? d.email : undefined,
    success_url: addParams(base, {paid: demandeId, session_id: "{CHECKOUT_SESSION_ID}"}),
    cancel_url: base,
    metadata: {demandeId, uid: d.uid},
    payment_intent_data: {
      application_fee_amount: Math.round(amount * 0.02), // 2 % commission WashDesk
      transfer_data: {destination: prof.stripeConnectAccountId},
      metadata: {demandeId, uid: d.uid}
    }
  });
  await dRef.update({paymentSessionId: session.id, montantAPayer: amount / 100});
  res.json({url: session.url});
}));

// Confirmation du paiement : on interroge Stripe, on ne croit pas le ?paid= de l'URL
exports.confirmConnectPayment = onRequest({secrets: ["STRIPE_SECRET"], cors: CORS}, handler(async (req, res) => {
  const stripe = require("stripe")(STRIPE_SECRET.value());
  const {demandeId, sessionId} = req.body || {};
  if (typeof demandeId !== "string" || typeof sessionId !== "string" || !sessionId.startsWith("cs_")) throw new HttpError(400, "Paramètres invalides");
  const dRef = db.collection("reservations_demandes").doc(demandeId);
  const d = (await dRef.get()).data();
  if (!d || d.paymentSessionId !== sessionId) throw new HttpError(404, "Paiement introuvable");
  if (d.statut === "payee") return res.json({paid: true});
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  if (session.metadata?.demandeId !== demandeId || session.payment_status !== "paid") return res.json({paid: false});
  await dRef.update({statut: "payee", paidAt: new Date().toISOString(), montantPaye: session.amount_total / 100});
  res.json({paid: true});
}));

// ═══════════════════════════════════════
// EMAIL — RESEND
// ═══════════════════════════════════════
const {onDocumentCreated, onDocumentUpdated} = require("firebase-functions/v2/firestore");
const RESEND_API_KEY = defineSecret("RESEND_API_KEY");

const FROM_EMAIL = "contact@washdesk.fr";
const FROM_NAME = "WashDesk";

async function sendEmail(apiKey, {to, subject, html}) {
  const {Resend} = require("resend");
  const resend = new Resend(apiKey);
  try {
    const result = await resend.emails.send({
      from: `${FROM_NAME} <${FROM_EMAIL}>`,
      to, subject, html
    });
    logger.info("Email envoyé:", result);
    return result;
  } catch(e) {
    logger.error("Erreur email:", e);
    throw e;
  }
}

function emailLayout(content) {
  return `<!DOCTYPE html>
<html lang="fr">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:'Helvetica Neue',Arial,sans-serif;background:#f0f3f8;color:#13203D;}
.wrap{max-width:600px;margin:0 auto;padding:32px 16px;}
.card{background:#ffffff;border-radius:16px;overflow:hidden;box-shadow:0 4px 24px rgba(19,32,61,.08);}
.header{background:#13203D;padding:28px 32px;text-align:center;}
.logo{font-size:1.5rem;font-weight:800;color:#ffffff;letter-spacing:-0.5px;}
.logo span{color:rgba(255,255,255,.5);}
.body{padding:32px;}
.title{font-size:1.3rem;font-weight:700;color:#13203D;margin-bottom:12px;}
.text{font-size:.92rem;color:#4a5568;line-height:1.7;margin-bottom:16px;}
.btn{display:inline-block;background:#13203D;color:#ffffff!important;text-decoration:none;padding:13px 28px;border-radius:10px;font-weight:700;font-size:.92rem;margin:8px 0;}
.highlight{background:#f0f3f8;border-radius:10px;padding:16px 20px;margin:16px 0;}
.highlight strong{color:#13203D;}
.divider{height:1px;background:#e8edf5;margin:20px 0;}
.footer{background:#f8f9fc;padding:20px 32px;text-align:center;border-top:1px solid #e8edf5;}
.footer p{font-size:.75rem;color:#8892a4;line-height:1.6;}
.footer a{color:#13203D;text-decoration:none;}
</style>
</head>
<body>
<div class="wrap">
<div class="card">
<div class="header"><div class="logo">Wash<span>Desk</span></div></div>
<div class="body">${content}</div>
<div class="footer">
<p>WashDesk — Le logiciel des pros du lavage auto<br>
<a href="https://washdesk.fr">washdesk.fr</a> · <a href="mailto:contact@washdesk.fr">contact@washdesk.fr</a></p>
<p style="margin-top:8px;">Vous recevez cet email car vous êtes inscrit sur WashDesk.</p>
</div>
</div>
</div>
</body>
</html>`;
}

const PLAN_NAMES = {starter:"Starter", basic:"Basic", pro:"Pro ⭐", proplus:"Pro+ 🚀"};
const PLAN_PRICES = {basic:"14,99€/mois", pro:"24,99€/mois", proplus:"34,99€/mois"};
const PLAN_FEATURES = {
  basic: "50 clients · 100 prestations · 20 devis · 50 factures · Agenda & Planning",
  pro: "Illimité · Agenda · Statistiques · Comptabilité · Marketing email/SMS",
  proplus: "Tout du Pro + Page de réservation en ligne avec paiement Stripe"
};

// ═══════════════════════════════════════
// 1. EMAIL DE BIENVENUE
// Déclencheur : création d'un profil utilisateur
// ═══════════════════════════════════════
exports.sendWelcomeEmail = onDocumentCreated(
  {document: "users_profiles/{uid}", secrets: ["RESEND_API_KEY"]},
  async (event) => {
    const data = event.data?.data();
    if (!data?.email) return;
    const prenom = data.prenom || data.nomEntreprise || "là";
    const tpl = await getEmailTemplate("welcome");
    if (!tpl) return;
    const subject = applyVars(tpl.subject, {prenom}, true);
    const html = emailLayout(applyVars(tpl.body, {prenom}));
    await sendEmail(RESEND_API_KEY.value(), {to: data.email, subject, html});
    logger.info("Email bienvenue envoyé à", data.email);
  }
);

// ═══════════════════════════════════════
// 2. CONFIRMATION D'ABONNEMENT
// Déclencheur : changement de plan vers payant
// ═══════════════════════════════════════
exports.sendSubscriptionConfirmEmail = onDocumentUpdated(
  {document: "users_profiles/{uid}", secrets: ["RESEND_API_KEY"]},
  async (event) => {
    const before = event.data?.before?.data();
    const after = event.data?.after?.data();
    if (!after?.email) return;

    const planBefore = before?.plan || "starter";
    const planAfter = after?.plan || "starter";

    // Email confirmation abonnement : plan avant = starter/free, plan après = payant
    if (planBefore === planAfter) return;
    if (!["basic","pro","proplus"].includes(planAfter)) return;
    // Ne pas envoyer si c'est une résiliation (géré ailleurs)
    if (["starter","free"].includes(planAfter)) return;

    const prenom = after.prenom || after.nomEntreprise || "là";
    const planName = PLAN_NAMES[planAfter] || planAfter;
    const planPrice = PLAN_PRICES[planAfter] || "";
    const planFeature = PLAN_FEATURES[planAfter] || "";
    const expiresAt = after.expiresAt
      ? new Date(after.expiresAt).toLocaleDateString("fr-FR", {day:"numeric", month:"long", year:"numeric"})
      : null;

    const tpl = await getEmailTemplate("subscription");
    if (!tpl) return;
    const vars = {
      prenom, plan: planName, prix: planPrice,
      fonctionnalites: planFeature,
      expiration: expiresAt ? `<strong>Valide jusqu'au :</strong> ${expiresAt}<br>` : ""
    };
    const subject = applyVars(tpl.subject, vars, true);
    const html = emailLayout(applyVars(tpl.body, vars));
    await sendEmail(RESEND_API_KEY.value(), {to: after.email, subject, html});
    logger.info("Email confirmation abonnement envoyé à", after.email);
  }
);

// ═══════════════════════════════════════
// 3. EXPIRATION ESSAI GRATUIT / ABONNEMENT
// Déclencheur : HTTP (cron job quotidien)
// ═══════════════════════════════════════
exports.dailyMaintenance = onSchedule(
  {schedule: "every day 09:00", timeZone: "Europe/Paris", secrets: ["RESEND_API_KEY"]},
  async () => {
    const now = new Date();
    const snap = await db.collection("users_profiles").where("plan", "in", PAID_PLANS).get();
    let sent = 0;
    let downgraded = 0;
    for (const doc of snap.docs) {
      const u = doc.data();
      if (!u.expiresAt) continue;
      const exp = new Date(u.expiresAt);
      // Accès offert par un code et arrivé à échéance → retour au plan gratuit
      if (u.billing === "code" && exp <= now) {
        await doc.ref.set({plan: "starter", billing: "free", subscriptionStatus: "expired",
          planData: admin.firestore.FieldValue.delete(), updatedAt: now.toISOString()}, {merge: true});
        await disableBookingIfNotProPlus(doc.id, "starter");
        downgraded++;
        continue;
      }
      // Rappels uniquement si l'accès va VRAIMENT s'arrêter (code ou résiliation programmée),
      // pas pour un abonnement Stripe qui se renouvelle automatiquement
      if (!(u.billing === "code" || u.subscriptionStatus === "canceling") || !u.email) continue;
      const daysLeft = Math.ceil((exp - now) / 86400000);
      if (daysLeft !== 7 && daysLeft !== 1) continue;
      const tpl = await getEmailTemplate(daysLeft === 7 ? "expiration_7" : "expiration_1");
      if (!tpl) continue;
      const vars = {
        prenom: u.prenom || u.company?.nomEntreprise || "",
        plan: PLAN_NAMES[u.plan] || u.plan,
        date_expiration: exp.toLocaleDateString("fr-FR", {day: "numeric", month: "long", year: "numeric"})
      };
      try {
        await sendEmail(RESEND_API_KEY.value(), {to: u.email, subject: applyVars(tpl.subject, vars, true), html: emailLayout(applyVars(tpl.body, vars))});
        sent++;
      } catch (e) { logger.error("Rappel non envoyé", doc.id, e.message); }
    }
    // Pages de réservation en ligne alors que le compte n'est plus Pro+ → hors ligne
    let pagesOff = 0;
    const actives = await db.collection("reservations_config").where("active", "==", true).get();
    for (const c of actives.docs) {
      const p = (await db.collection("users_profiles").doc(c.id).get()).data() || {};
      const plan = typeof p.plan === "string" ? p.plan : (p.plan?.type || "starter");
      if (plan !== "proplus") { await c.ref.update({active: false, updatedAt: now.toISOString()}); pagesOff++; }
    }
    // Slugs (adresses des pages) : enregistre ceux qui ne sont pas encore réservés.
    // Premier arrivé, premier servi : un slug déjà pris par un autre compte n'est pas écrasé.
    let slugsClaimed = 0;
    const configs = await db.collection("reservations_config").get();
    for (const c of configs.docs) {
      const slug = c.data().slug;
      if (typeof slug !== "string" || !/^[a-z0-9-]{3,40}$/.test(slug)) continue;
      const ref = db.collection("slugs").doc(slug);
      const created = await db.runTransaction(async (tx) => {
        if ((await tx.get(ref)).exists) return false;
        tx.set(ref, {uid: c.id, createdAt: now.toISOString()});
        return true;
      });
      if (created) slugsClaimed++;
    }
    // Statut public du paiement en ligne (lu par la page de réservation)
    const connected = await db.collection("users_profiles").where("stripeConnectStatus", "in", ["active", "pending"]).get();
    for (const u of connected.docs) {
      await setConnectPublic(u.id, u.data().stripeConnectStatus === "active" && u.data().plan === "proplus");
    }
    logger.info(`dailyMaintenance: ${sent} rappel(s), ${downgraded} accès expiré(s), ${pagesOff} page(s) mise(s) hors ligne, ${slugsClaimed} slug(s) enregistré(s)`);
  }
);

// ═══════════════════════════════════════
// 4. RÉSILIATION D'ABONNEMENT
// Déclencheur : retour au plan starter/free
// ═══════════════════════════════════════
exports.sendCancellationEmail = onDocumentUpdated(
  {document: "users_profiles/{uid}", secrets: ["RESEND_API_KEY"]},
  async (event) => {
    const before = event.data?.before?.data();
    const after = event.data?.after?.data();
    if (!after?.email) return;

    const planBefore = before?.plan || "starter";
    const planAfter = after?.plan || "starter";

    // Résiliation : plan avant = payant, plan après = starter/free
    if (!["basic","pro","proplus"].includes(planBefore)) return;
    if (!["starter","free"].includes(planAfter)) return;

    const prenom = after.prenom || after.nomEntreprise || "là";
    const planName = PLAN_NAMES[planBefore] || planBefore;

    const tpl = await getEmailTemplate("cancellation");
    if (!tpl) return;
    const vars = {prenom, plan: planName};
    const subject = applyVars(tpl.subject, vars, true);
    const html = emailLayout(applyVars(tpl.body, vars));
    await sendEmail(RESEND_API_KEY.value(), {to: after.email, subject, html});
    logger.info("Email résiliation envoyé à", after.email);
  }
);

// ═══════════════════════════════════════
// EMAIL DEPUIS LE BACK-OFFICE ADMIN
// ═══════════════════════════════════════
exports.sendAdminEmail = onRequest(
  {secrets: ["RESEND_API_KEY"], cors: CORS},
  async (req, res) => {
    if (req.method !== "POST") return res.status(405).send("Method Not Allowed");
    if (!(await isAdminRequest(req))) return res.status(401).json({error: "Non autorisé"});
    const {to, subject, htmlContent} = req.body || {};
    if (typeof to !== "string" || !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(to) || !subject || !htmlContent) {
      return res.status(400).json({error: "Paramètres manquants ou invalides"});
    }
    try {
      const result = await sendEmail(RESEND_API_KEY.value(), {
        to,
        subject,
        html: emailLayout(htmlContent)
      });
      res.json({success: true, result});
    } catch(e) {
      res.status(500).json({error: "Erreur serveur"});
    }
  }
);

// ═══════════════════════════════════════
// GESTION DES TEMPLATES EMAIL
// ═══════════════════════════════════════

// Templates par défaut (utilisés si Firestore n'a pas de template)
const DEFAULT_TEMPLATES = {
  welcome: {
    subject: "🎉 Bienvenue sur WashDesk, {prenom} !",
    body: `<div class="title">🎉 Bienvenue sur WashDesk, {prenom} !</div>
<p class="text">Votre compte est créé et prêt à l'emploi. Gérez vos clients, prestations, devis et factures depuis une seule application — partout, sur tous vos appareils.</p>
<div class="highlight">
<strong>🚀 Pour bien démarrer :</strong><br><br>
<span style="font-size:.88rem;color:#4a5568;line-height:2;">
1️⃣ Renseignez les infos de votre entreprise<br>
2️⃣ Créez vos formules de lavage<br>
3️⃣ Ajoutez votre premier client<br>
4️⃣ Créez votre première prestation
</span>
</div>
<a href="https://washdesk.fr/dashboard.html" class="btn">Accéder à mon espace WashDesk →</a>
<p class="text" style="margin-top:16px;font-size:.82rem;">Une question ? Répondez directement à cet email 😊</p>`
  },
  subscription: {
    subject: "✅ Abonnement WashDesk {plan} activé !",
    body: `<div class="title">✅ Votre abonnement {plan} est activé !</div>
<p class="text">Bonjour {prenom}, merci pour votre confiance ! Votre plan <strong>{plan}</strong> est maintenant actif.</p>
<div class="highlight">
<strong>📋 Récapitulatif :</strong><br><br>
<span style="font-size:.88rem;color:#4a5568;line-height:2;">
<strong>Plan :</strong> {plan}<br>
<strong>Tarif :</strong> {prix}<br>
{expiration}
<strong>Inclus :</strong> {fonctionnalites}
</span>
</div>
<a href="https://washdesk.fr/dashboard.html" class="btn">Accéder à mon espace →</a>
<p class="text" style="margin-top:16px;font-size:.82rem;">Pour gérer votre abonnement, rendez-vous dans <strong>Mon abonnement → Gérer mon abonnement</strong>.</p>`
  },
  expiration_7: {
    subject: "⏰ Votre abonnement WashDesk expire dans 7 jours",
    body: `<div class="title">⏰ Votre abonnement expire dans 7 jours</div>
<p class="text">Bonjour {prenom}, votre abonnement <strong>{plan}</strong> expire le <strong>{date_expiration}</strong>.</p>
<p class="text">Pour continuer à profiter de toutes vos fonctionnalités sans interruption, renouvelez votre abonnement dès maintenant.</p>
<a href="https://washdesk.fr/dashboard.html" class="btn">Renouveler mon abonnement →</a>
<p class="text" style="margin-top:16px;font-size:.82rem;">Sans renouvellement, votre compte passera en plan Gratuit le {date_expiration}. Vos données seront conservées.</p>`
  },
  expiration_1: {
    subject: "🚨 Dernier jour — votre abonnement WashDesk expire demain",
    body: `<div class="title">🚨 Dernière chance — votre abonnement expire demain !</div>
<p class="text">Bonjour {prenom}, c'est le dernier jour ! Votre abonnement <strong>{plan}</strong> expire demain le <strong>{date_expiration}</strong>.</p>
<a href="https://washdesk.fr/dashboard.html" class="btn">Renouveler maintenant →</a>`
  },
  cancellation: {
    subject: "Résiliation de votre abonnement WashDesk",
    body: `<div class="title">😢 Votre abonnement a été résilié</div>
<p class="text">Bonjour {prenom}, votre abonnement <strong>{plan}</strong> a bien été résilié. Votre compte est maintenant en plan Gratuit.</p>
<div class="highlight">
<strong>📋 Ce qui change :</strong><br><br>
<span style="font-size:.88rem;color:#4a5568;line-height:2;">
✅ Vos données sont conservées<br>
✅ Vous gardez accès à vos données existantes<br>
⚠️ Les fonctionnalités Pro ne sont plus accessibles
</span>
</div>
<a href="https://washdesk.fr/dashboard.html" class="btn">Réactiver mon abonnement →</a>
<p class="text" style="margin-top:16px;font-size:.82rem;">Votre avis nous aide à améliorer WashDesk. Écrivez-nous à <a href="mailto:contact@washdesk.fr" style="color:#13203D;">contact@washdesk.fr</a> 🙏</p>`
  }
};

// Charger un template depuis Firestore (avec fallback sur défaut)
async function getEmailTemplate(type) {
  try {
    const doc = await db.collection("email_templates").doc(type).get();
    if (doc.exists) return doc.data();
  } catch(e) {
    logger.warn("Template non trouvé dans Firestore, utilisation du défaut:", type);
  }
  return DEFAULT_TEMPLATES[type] || null;
}

// Remplacer les variables dans un template
const RAW_HTML_VARS = ["expiration"]; // variables construites par le serveur, déjà en HTML
function escapeHtml(v) {
  return String(v ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"}[c]));
}
// isSubject : un objet d'e-mail n'est pas du HTML → on retire juste les retours à la ligne
function applyVars(template, vars, isSubject) {
  let result = String(template || "");
  for (const [key, val] of Object.entries(vars)) {
    const v = isSubject ? String(val ?? "").replace(/[\r\n]+/g, " ").slice(0, 120)
      : (RAW_HTML_VARS.includes(key) ? String(val ?? "") : escapeHtml(val));
    result = result.split(`{${key}}`).join(v);
  }
  return result;
}

// Initialiser les templates par défaut dans Firestore
exports.initEmailTemplates = onRequest(
  {cors: CORS},
  async (req, res) => {
    if (!(await isAdminRequest(req))) return res.status(401).json({error: "Non autorisé"});
    try {
      const batch = db.batch();
      for (const [type, template] of Object.entries(DEFAULT_TEMPLATES)) {
        const ref = db.collection("email_templates").doc(type);
        batch.set(ref, {...template, updatedAt: new Date().toISOString()}, {merge: true});
      }
      await batch.commit();
      res.json({success: true, templates: Object.keys(DEFAULT_TEMPLATES)});
    } catch(e) {
      res.status(500).json({error: "Erreur serveur"});
    }
  }
);

// Sauvegarder un template depuis le back-office
exports.saveEmailTemplate = onRequest(
  {cors: CORS},
  async (req, res) => {
    if (req.method !== "POST") return res.status(405).send("Method Not Allowed");
    if (!(await isAdminRequest(req))) return res.status(401).json({error: "Non autorisé"});
    const {type, subject, body} = req.body || {};
    if (!Object.keys(DEFAULT_TEMPLATES).includes(type) || typeof subject !== "string" || typeof body !== "string" ||
        subject.length > 200 || body.length > 50000) {
      return res.status(400).json({error: "Paramètres manquants ou invalides"});
    }
    try {
      await db.collection("email_templates").doc(type).set({
        subject, body, updatedAt: new Date().toISOString()
      });
      res.json({success: true});
    } catch(e) {
      res.status(500).json({error: "Erreur serveur"});
    }
  }
);
