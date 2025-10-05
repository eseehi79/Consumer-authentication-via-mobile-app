;; Consumer Authentication Smart Contract
;; Manages user authentication sessions via mobile app

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authenticated (err u101))
(define-constant err-session-expired (err u102))
(define-constant err-invalid-credentials (err u103))
(define-constant err-already-registered (err u104))
(define-constant err-user-not-found (err u105))
(define-constant err-session-not-found (err u106))

;; Session duration in seconds (24 hours)
(define-constant session-duration u86400)

;; Data Variables
(define-data-var nonce-counter uint u0)

;; Data Maps
;; User registration data
(define-map users
    principal
    {
        username: (string-ascii 50),
        password-hash: (buff 32),
        registered-at: uint,
        is-active: bool
    }
)

;; Active sessions
(define-map sessions
    principal
    {
        session-id: (buff 32),
        created-at: uint,
        expires-at: uint,
        device-id: (string-ascii 100),
        is-active: bool
    }
)

;; Session tokens for quick lookup
(define-map session-tokens
    (buff 32)
    principal
)

;; Authentication attempts tracking
(define-map auth-attempts
    principal
    {
        count: uint,
        last-attempt: uint
    }
)

;; Read-only functions

;; Check if user is registered
(define-read-only (is-user-registered (user principal))
    (is-some (map-get? users user))
)

;; Get user info (without password hash)
(define-read-only (get-user-info (user principal))
    (match (map-get? users user)
        user-data (ok {
            username: (get username user-data),
            registered-at: (get registered-at user-data),
            is-active: (get is-active user-data)
        })
        (err err-user-not-found)
    )
)

;; Check if session is valid
(define-read-only (is-session-valid (user principal) (current-time uint))
    (match (map-get? sessions user)
        session-data (and
            (get is-active session-data)
            (> (get expires-at session-data) current-time)
        )
        false
    )
)

;; Get session info
(define-read-only (get-session-info (user principal))
    (match (map-get? sessions user)
        session-data (ok session-data)
        (err err-session-not-found)
    )
)

;; Verify session token
(define-read-only (verify-session-token (token (buff 32)) (current-time uint))
    (match (map-get? session-tokens token)
        user (ok {
            user: user,
            is-valid: (is-session-valid user current-time)
        })
        (err err-session-not-found)
    )
)

;; Private functions

;; Generate session ID using nonce and user data
(define-private (generate-session-id (user principal) (current-time uint))
    (let
        (
            (current-nonce (var-get nonce-counter))
        )
        (begin
            (var-set nonce-counter (+ current-nonce u1))
            (hash160 (concat
                (concat (unwrap-panic (to-consensus-buff? user)) 
                        (unwrap-panic (to-consensus-buff? current-time)))
                (unwrap-panic (to-consensus-buff? current-nonce))
            ))
        )
    )
)

;; Public functions

;; Register new user
(define-public (register-user (username (string-ascii 50)) (password-hash (buff 32)) (current-time uint))
    (let
        (
            (user tx-sender)
        )
        (if (is-user-registered user)
            (err err-already-registered)
            (begin
                (map-set users user {
                    username: username,
                    password-hash: password-hash,
                    registered-at: current-time,
                    is-active: true
                })
                (ok true)
            )
        )
    )
)

;; Authenticate user and create session
(define-public (authenticate (password-hash (buff 32)) (device-id (string-ascii 100)) (current-time uint))
    (let
        (
            (user tx-sender)
            (user-data (unwrap! (map-get? users user) (err err-user-not-found)))
        )
        (if (and 
                (is-eq (get password-hash user-data) password-hash)
                (get is-active user-data))
            (let
                (
                    (session-id (generate-session-id user current-time))
                    (expires-at (+ current-time session-duration))
                )
                (begin
                    ;; Create session
                    (map-set sessions user {
                        session-id: session-id,
                        created-at: current-time,
                        expires-at: expires-at,
                        device-id: device-id,
                        is-active: true
                    })
                    ;; Map token to user
                    (map-set session-tokens session-id user)
                    ;; Reset auth attempts
                    (map-delete auth-attempts user)
                    (ok {
                        session-id: session-id,
                        expires-at: expires-at
                    })
                )
            )
            (begin
                ;; Track failed attempt
                (match (map-get? auth-attempts user)
                    attempts-data (map-set auth-attempts user {
                        count: (+ (get count attempts-data) u1),
                        last-attempt: current-time
                    })
                    (map-set auth-attempts user {
                        count: u1,
                        last-attempt: current-time
                    })
                )
                (err err-invalid-credentials)
            )
        )
    )
)

;; Refresh session
(define-public (refresh-session (current-time uint))
    (let
        (
            (user tx-sender)
            (session-data (unwrap! (map-get? sessions user) (err err-session-not-found)))
        )
        (if (is-session-valid user current-time)
            (let
                (
                    (new-expires-at (+ current-time session-duration))
                )
                (begin
                    (map-set sessions user (merge session-data {
                        expires-at: new-expires-at
                    }))
                    (ok new-expires-at)
                )
            )
            (err err-session-expired)
        )
    )
)

;; Logout (invalidate session)
(define-public (logout)
    (let
        (
            (user tx-sender)
            (session-data (unwrap! (map-get? sessions user) (err err-session-not-found)))
        )
        (begin
            ;; Invalidate session
            (map-set sessions user (merge session-data {
                is-active: false
            }))
            ;; Remove token mapping
            (map-delete session-tokens (get session-id session-data))
            (ok true)
        )
    )
)

;; Update password
(define-public (update-password (old-password-hash (buff 32)) (new-password-hash (buff 32)))
    (let
        (
            (user tx-sender)
            (user-data (unwrap! (map-get? users user) (err err-user-not-found)))
        )
        (if (is-eq (get password-hash user-data) old-password-hash)
            (begin
                (map-set users user (merge user-data {
                    password-hash: new-password-hash
                }))
                (ok true)
            )
            (err err-invalid-credentials)
        )
    )
)

;; Deactivate user account
(define-public (deactivate-account)
    (let
        (
            (user tx-sender)
            (user-data (unwrap! (map-get? users user) (err err-user-not-found)))
        )
        (begin
            (map-set users user (merge user-data {
                is-active: false
            }))
            ;; Also logout
            (match (map-get? sessions user)
                session-data (begin
                    (map-set sessions user (merge session-data {
                        is-active: false
                    }))
                    (map-delete session-tokens (get session-id session-data))
                    (ok true)
                )
                (ok true)
            )
        )
    )
)

;; Admin function: force logout user
(define-public (admin-force-logout (user principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (let
            (
                (session-data (unwrap! (map-get? sessions user) err-session-not-found))
            )
            (begin
                (map-set sessions user (merge session-data {
                    is-active: false
                }))
                (map-delete session-tokens (get session-id session-data))
                (ok true)
            )
        )
    )
)