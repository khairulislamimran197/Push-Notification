# Push hub

One admin panel that sends push notifications to topics of many Android apps.
Each app has its own Firebase project. The hub stores each project's service-account key encrypted,
and uses the right key to send.

Only the admin (you) can log in. The hub never ships keys to phones.

---------------------------------------------------------------------
## How it works

1. You add an app: package name, display name, topics, and that app's Firebase service-account JSON.
2. The hub checks the key, and creates the Android app in that Firebase project if it does not exist.
3. You send: choose app, topic, title, message (optional image and project ID).
4. The hub sends an FCM data message to that topic, with `restrictedPackageName` set to the app's package.
   Only phones with that app receive it.
5. Every send is recorded under `hub/history` in the hub's database.

---------------------------------------------------------------------
## 1. Create the hub's own Firebase project

The hub needs a small database for its registry and history. Use a separate project, not one of the apps.

1. Firebase Console → Add project, e.g. `push-hub`. Create a Realtime Database (note its URL).
2. Database → Rules, set:
   ```json
   { "rules": { ".read": false, ".write": false } }
   ```
   The hub uses the Admin SDK, which ignores these rules. Nobody else can read the registry.
3. Project settings → Service accounts → **Generate new private key**. Keep this JSON for step 4.

## 2. Create the keys you need

Run these on your PC (Node.js 18+ installed), in the `push-hub` folder after `npm install`:

- **Admin password hash:**
  ```
  npm run make-password -- "your-long-password-12+chars"
  ```
  Copy the output → `ADMIN_PASSWORD_HASH`.
- **Encryption key (32 random bytes, base64):**
  ```
  node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
  ```
  Copy → `HUB_ENCRYPTION_KEY`. Store it safely. If you lose it, saved app keys cannot be decrypted.
- **Session secret:**
  ```
  node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
  ```
  Copy → `SESSION_SECRET`.

## 3. Put the code on GitHub (private repo)

Upload to the repo ROOT: `server.js`, `package.json`, `render.yaml`, `tools/make-password.js`,
`.gitignore`, `README.md`. Do NOT upload any key file or `node_modules`.

## 4. Create the Render web service

1. https://render.com → New → **Blueprint** → select the repo → Apply (reads `render.yaml`),
   or New → **Web Service**: Node, Build `npm install`, Start `npm start`, Free plan, Health check `/health`.
2. Environment variables (exact names):

| Name | Value |
|---|---|
| `ADMIN_USERNAME` | your login name |
| `ADMIN_PASSWORD_HASH` | from step 2 |
| `SESSION_SECRET` | from step 2 |
| `HUB_ENCRYPTION_KEY` | from step 2 |
| `HUB_DATABASE_URL` | the hub project's database URL, e.g. `https://push-hub-xxxx-default-rtdb.firebaseio.com` |
| `HUB_SERVICE_ACCOUNT_JSON` | the whole hub key JSON from step 1 (paste as is) |

3. Save. Logs should show `Push hub running on port 10000`.
4. Open `https://<service>.onrender.com/` → log in.

## 5. Add an app (for each third-party app)

The app's owner must give you access to their Firebase project. Two ways:

**A. They create a service account key for you (simplest):**
Their Firebase Console → Project settings → Service accounts → Generate new private key.
They send you that JSON privately. Keep it out of chat logs if possible.

**B. You add the hub's service account as a member:**
In their project: Project settings → Users and permissions → add the hub's service account email as **Editor**,
then create a key for it only if needed. Option A is simpler.

Then in the hub: fill in package name (`com.example.app`), display name, topics (`news,offers`),
and paste the JSON. Submit.

The hub creates the Android app in their project if it is missing. Then the owner downloads
`google-services.json` from the hub (link on the dashboard) and puts it in their app.

## 6. The target app (what its developer adds)

The third-party app must contain these, otherwise phones will not show anything:

**`app/build.gradle`**: the Google services plugin and `implementation("com.google.firebase:firebase-messaging")`.

**Subscribe to each topic** (for example in the main Activity's `onCreate`):
```kotlin
FirebaseMessaging.getInstance().subscribeToTopic("news")
```

**A service that shows the notification** (`app/src/main/java/<package>/PushService.kt`):
```kotlin
class PushService : FirebaseMessagingService() {
    override fun onMessageReceived(msg: RemoteMessage) {
        val title = msg.data["title"] ?: "Notification"
        val body = msg.data["message"].orEmpty()
        val channelId = "hub_push"
        // Create the channel once (Android 8+) before notifying.
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(channelId, "Notifications", NotificationManager.IMPORTANCE_HIGH))
        val n = NotificationCompat.Builder(this, channelId)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(body)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(this).notify(System.currentTimeMillis().toInt(), n)
    }
}
```
**`AndroidManifest.xml`**: register the service with the `com.google.firebase.MESSAGING_EVENT` intent filter,
and ask for `POST_NOTIFICATIONS` on Android 13+.

Give the app developer this section. The hub does not change their code.

## 7. Test

1. Add a test app with a topic `test`.
2. Install that app on a phone, open it once, allow notifications.
3. In the hub: choose the app, topic `test`, send.
4. The hub shows "Sent". The phone gets the notification.

---------------------------------------------------------------------
## Security checklist

- [ ] Hub repo is private. No key files in git or zips.
- [ ] Hub database rules are `.read: false, .write: false`.
- [ ] `HUB_ENCRYPTION_KEY` backed up somewhere safe (losing it loses all saved app keys).
- [ ] Admin password is long and unique. Login is limited to 5 failures per 15 minutes per IP.
- [ ] Only you have the hub URL and login. Use HTTPS only (Render does this).
- [ ] Each target app's key only has access to its own project, with the lowest role that works.
- [ ] You rotate keys if a developer leaves or a key may have leaked.

## Limits and honest notes

- **Consent and terms:** Only add apps whose owners asked you to send for them. Their Firebase project
  and Google's terms of service are their responsibility too.
- **Topic security:** Topics are not secrets. Anyone can subscribe a phone to a topic. Do not send
  sensitive data in a push. Send only what is safe to show to every subscriber.
- **Keys are sensitive:** A leaked service-account key can control the whole target project.
  This hub holds many keys, so it is a high-value target. Keep the admin login strong.
- **Free plan:** this hub is light, but it still sleeps on the free web plan. Use the same UptimeRobot
  `/health` pinger described in the push-listener guide. For reliable sending, use a paid web instance.
- **Not verified here:** this code was syntax-checked, not run against Firebase. The Firebase project
  management calls (`createAndroidApp`, `listAndroidApps`, `getConfig`) need the service account to have
  the right role. Test with a throwaway project first.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Missing environment variable X` in Logs | Variable not set on Render | Add it under Environment and redeploy |
| Login says wrong password | Hash made from a different password | Regenerate `ADMIN_PASSWORD_HASH` |
| "Could not access that Firebase project" | Key lacks rights on that project | Give the service account Editor / Firebase Admin |
| Send fails with `messaging/...` | FCM rejected it | Check the error text shown on the page |
| Phones get nothing, send says Sent | App not subscribed to the topic, or no permission | Open the app once, allow notifications, check the topic name |
| Login cookie not kept | Using plain HTTP | Use the https:// URL |
