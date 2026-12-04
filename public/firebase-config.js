// Paste the values from Firebase Console > Project settings > Your apps > Web app (the config object).
// These values are public by design. Security comes from firestore.rules and Firebase Auth, not from hiding them.
// Until the PUT_ values are replaced, the app shows a setup message instead of trying to connect.
export const firebaseConfig = {
  apiKey: 'PUT_API_KEY',
  authDomain: 'PUT_PROJECT_ID.firebaseapp.com',
  projectId: 'PUT_PROJECT_ID',
  appId: 'PUT_APP_ID',
};
