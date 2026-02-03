(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-hash (err u103))
(define-constant err-unauthorized (err u104))
(define-constant err-data-corrupted (err u105))
(define-constant err-invalid-signature (err u106))
(define-constant err-data-expired (err u107))
(define-constant err-invalid-expiration (err u108))
(define-constant err-invalid-version (err u109))
(define-constant err-version-not-found (err u110))
(define-constant err-slug-exists (err u111))
(define-constant err-slug-not-found (err u112))

(define-data-var contract-active bool true)
(define-data-var next-data-id uint u0)
(define-data-var total-data-entries uint u0)
(define-data-var integrity-checks-count uint u0)
(define-data-var expired-data-count uint u0)
(define-data-var total-versions-created uint u0)

(define-map data-registry
    { data-id: uint }
    {
        owner: principal,
        data-hash: (buff 32),
        timestamp: uint,
        verified: bool,
        access-level: uint,
        description: (string-ascii 256),
        expires-at: (optional uint),
        current-version: uint,
    }
)

(define-map data-content
    { data-id: uint }
    { content: (string-utf8 1024) }
)

(define-map user-permissions
    {
        user: principal,
        data-id: uint,
    }
    {
        can-read: bool,
        can-verify: bool,
        granted-by: principal,
    }
)

(define-map integrity-logs
    { log-id: uint }
    {
        data-id: uint,
        checker: principal,
        result: bool,
        timestamp: uint,
        expected-hash: (buff 32),
        actual-hash: (buff 32),
    }
)

(define-map authorized-verifiers
    { verifier: principal }
    {
        authorized: bool,
        authorized-by: principal,
        timestamp: uint,
    }
)

(define-map data-version-history
    { data-id: uint, version: uint }
    {
        content: (string-utf8 1024),
        data-hash: (buff 32),
        timestamp: uint,
        modified-by: principal,
        change-reason: (string-ascii 128),
    }
)

(define-map version-metadata
    { data-id: uint }
    {
        total-versions: uint,
        last-version-timestamp: uint,
    }
)

(define-map slug-index
    { slug: (string-ascii 64) }
    { data-id: uint }
)

(define-map id-slug
    { data-id: uint }
    { slug: (string-ascii 64) }
)

(define-private (generate-data-hash (content (string-utf8 1024)))
    (keccak256 (unwrap-panic (to-consensus-buff? content)))
)

(define-private (increment-data-id)
    (let ((current-id (var-get next-data-id)))
        (var-set next-data-id (+ current-id u1))
        current-id
    )
)

(define-private (is-contract-active)
    (var-get contract-active)
)

(define-private (is-owner (user principal))
    (is-eq user contract-owner)
)

(define-private (can-access-data
        (user principal)
        (data-id uint)
    )
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) false)))
        (or
            (is-eq user (get owner data-info))
            (is-owner user)
            (default-to false
                (get can-read
                    (map-get? user-permissions {
                        user: user,
                        data-id: data-id,
                    })
                ))
        )
    )
)

(define-private (is-authorized-verifier (user principal))
    (or
        (is-owner user)
        (default-to false
            (get authorized (map-get? authorized-verifiers { verifier: user }))
        )
    )
)

(define-private (is-data-expired (data-id uint))
    (let ((data-info (map-get? data-registry { data-id: data-id })))
        (match data-info
            some-data 
                (let ((current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1)))))
                    (match (get expires-at some-data)
                        some-expiry (> current-time some-expiry)
                        false
                    )
                )
            false
        )
    )
)

(define-private (validate-expiration-time (expiry-time uint))
    (let ((current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1)))))
        (> expiry-time current-time)
    )
)

(define-read-only (get-data-info (data-id uint))
    (map-get? data-registry { data-id: data-id })
)

(define-read-only (get-data-content (data-id uint))
    (if (can-access-data tx-sender data-id)
        (if (is-data-expired data-id)
            err-data-expired
            (ok (map-get? data-content { data-id: data-id }))
        )
        err-unauthorized
    )
)

(define-read-only (verify-data-integrity (data-id uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (stored-hash (get data-hash data-info))
            (current-hash (generate-data-hash (get content content-info)))
        )
        (ok (is-eq stored-hash current-hash))
    )
)

(define-read-only (get-contract-stats)
    {
        total-entries: (var-get total-data-entries),
        integrity-checks: (var-get integrity-checks-count),
        contract-active: (var-get contract-active),
        next-id: (var-get next-data-id),
        expired-entries: (var-get expired-data-count),
    }
)

(define-read-only (get-user-permissions
        (user principal)
        (data-id uint)
    )
    (map-get? user-permissions {
        user: user,
        data-id: data-id,
    })
)

(define-read-only (get-integrity-log (log-id uint))
    (map-get? integrity-logs { log-id: log-id })
)

(define-read-only (is-verifier-authorized (verifier principal))
    (default-to false
        (get authorized (map-get? authorized-verifiers { verifier: verifier }))
    )
)

(define-public (set-data-slug
        (data-id uint)
        (slug (string-ascii 64))
    )
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (existing-slug (map-get? id-slug { data-id: data-id }))
            (slug-entry (map-get? slug-index { slug: slug }))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (or (is-eq tx-sender (get owner data-info)) (is-owner tx-sender)) err-unauthorized)
        (asserts! (is-none slug-entry) err-slug-exists)
        (match existing-slug
            some-slug (map-delete slug-index { slug: (get slug some-slug) })
            true
        )
        (asserts! (map-set id-slug { data-id: data-id } { slug: slug }) err-unauthorized)
        (asserts! (map-set slug-index { slug: slug } { data-id: data-id }) err-unauthorized)
        (ok true)
    )
)

(define-read-only (get-data-id-by-slug (slug (string-ascii 64)))
    (map-get? slug-index { slug: slug })
)

(define-read-only (get-data-content-by-slug (slug (string-ascii 64)))
    (let ((entry (map-get? slug-index { slug: slug })))
        (match entry
            some-entry (let ((data-id (get data-id some-entry)))
                (if (can-access-data tx-sender data-id)
                    (if (is-data-expired data-id)
                        err-data-expired
                        (ok (map-get? data-content { data-id: data-id }))
                    )
                    err-unauthorized
                )
            )
            err-slug-not-found
        )
    )
)

(define-public (update-data-by-slug
        (slug (string-ascii 64))
        (new-content (string-utf8 1024))
    )
    (let (
            (entry (map-get? slug-index { slug: slug }))
        )
        (match entry
            some-entry (let (
                    (data-id (get data-id some-entry))
                    (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
                    (new-hash (generate-data-hash new-content))
                    (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
                )
                (asserts! (is-contract-active) err-owner-only)
                (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)
                (asserts! (map-set data-content { data-id: data-id } { content: new-content }) err-unauthorized)
                (map-set data-registry { data-id: data-id }
                    (merge data-info {
                        data-hash: new-hash,
                        timestamp: current-time,
                        verified: false,
                    })
                )
                (ok true)
            )
            err-slug-not-found
        )
    )
)

(define-public (store-data
        (content (string-utf8 1024))
        (description (string-ascii 256))
        (access-level uint)
    )
    (let (
            (data-id (increment-data-id))
            (content-hash (generate-data-hash content))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (<= access-level u3) err-unauthorized)
        (asserts! (map-set data-registry { data-id: data-id } {
            owner: tx-sender,
            data-hash: content-hash,
            timestamp: current-time,
            verified: true,
            access-level: access-level,
            description: description,
            expires-at: none,
            current-version: u0,
        }) err-unauthorized)
        (asserts! (map-set data-content { data-id: data-id } { content: content }) err-unauthorized)

        (var-set total-data-entries (+ (var-get total-data-entries) u1))
        (ok data-id)
    )
)

(define-public (store-data-with-expiration
        (content (string-utf8 1024))
        (description (string-ascii 256))
        (access-level uint)
        (expiry-time uint)
    )
    (let (
            (data-id (increment-data-id))
            (content-hash (generate-data-hash content))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (<= access-level u3) err-unauthorized)
        (asserts! (validate-expiration-time expiry-time) err-invalid-expiration)

        (asserts! (map-set data-registry { data-id: data-id } {
            owner: tx-sender,
            data-hash: content-hash,
            timestamp: current-time,
            verified: true,
            access-level: access-level,
            description: description,
            expires-at: (some expiry-time),
            current-version: u0,
        }) err-unauthorized)
        (asserts! (map-set data-content { data-id: data-id } { content: content }) err-unauthorized)

        (var-set total-data-entries (+ (var-get total-data-entries) u1))
        (ok data-id)
    )
)

(define-public (update-data
        (data-id uint)
        (new-content (string-utf8 1024))
    )
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (new-hash (generate-data-hash new-content))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)

        (map-set data-content { data-id: data-id } { content: new-content })

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                data-hash: new-hash,
                timestamp: current-time,
                verified: false,
            })
        )

        (ok true)
    )
)

(define-public (verify-and-mark-integrity (data-id uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (stored-hash (get data-hash data-info))
            (current-hash (generate-data-hash (get content content-info)))
            (is-valid (is-eq stored-hash current-hash))
            (log-id (var-get integrity-checks-count))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-authorized-verifier tx-sender) err-unauthorized)

        (map-set integrity-logs { log-id: log-id } {
            data-id: data-id,
            checker: tx-sender,
            result: is-valid,
            timestamp: current-time,
            expected-hash: stored-hash,
            actual-hash: current-hash,
        })

        (if is-valid
            (map-set data-registry { data-id: data-id }
                (merge data-info { verified: true })
            )
            (map-set data-registry { data-id: data-id }
                (merge data-info { verified: false })
            )
        )

        (var-set integrity-checks-count (+ (var-get integrity-checks-count) u1))

        (if is-valid
            (ok true)
            err-data-corrupted
        )
    )
)

(define-public (grant-permission
        (user principal)
        (data-id uint)
        (can-read bool)
        (can-verify bool)
    )
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts!
            (or (is-eq tx-sender (get owner data-info)) (is-owner tx-sender))
            err-unauthorized
        )

        (map-set user-permissions {
            user: user,
            data-id: data-id,
        } {
            can-read: can-read,
            can-verify: can-verify,
            granted-by: tx-sender,
        })

        (ok true)
    )
)

(define-public (revoke-permission
        (user principal)
        (data-id uint)
    )
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts!
            (or (is-eq tx-sender (get owner data-info)) (is-owner tx-sender))
            err-unauthorized
        )

        (map-delete user-permissions {
            user: user,
            data-id: data-id,
        })
        (ok true)
    )
)

(define-public (authorize-verifier (verifier principal))
    (let ((current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1)))))
        (asserts! (is-owner tx-sender) err-owner-only)
        (asserts! (is-contract-active) err-owner-only)

        (map-set authorized-verifiers { verifier: verifier } {
            authorized: true,
            authorized-by: tx-sender,
            timestamp: current-time,
        })

        (ok true)
    )
)

(define-public (revoke-verifier (verifier principal))
    (begin
        (asserts! (is-owner tx-sender) err-owner-only)
        (asserts! (is-contract-active) err-owner-only)

        (map-set authorized-verifiers { verifier: verifier } {
            authorized: false,
            authorized-by: tx-sender,
            timestamp: u0,
        })

        (ok true)
    )
)

(define-public (bulk-verify-integrity (data-ids (list 20 uint)))
    (let ((results (map verify-data-integrity data-ids)))
        (asserts! (is-authorized-verifier tx-sender) err-unauthorized)
        (asserts! (is-contract-active) err-owner-only)
        (ok results)
    )
)

(define-public (transfer-ownership
        (data-id uint)
        (new-owner principal)
    )
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)

        (map-set data-registry { data-id: data-id }
            (merge data-info { owner: new-owner })
        )

        (ok true)
    )
)

(define-public (set-contract-status (active bool))
    (begin
        (asserts! (is-owner tx-sender) err-owner-only)
        (var-set contract-active active)
        (ok active)
    )
)

(define-public (emergency-pause)
    (begin
        (asserts! (is-owner tx-sender) err-owner-only)
        (var-set contract-active false)
        (ok true)
    )
)

(define-public (compute-data-signature
        (data-id uint)
        (signature-data (string-ascii 128))
    )
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (content-buff (unwrap-panic (to-consensus-buff? (get content content-info))))
            (signature-buff (unwrap-panic (to-consensus-buff? signature-data)))
            (combined-buff (concat content-buff signature-buff))
            (signature-hash (keccak256 combined-buff))
        )
        (asserts! (can-access-data tx-sender data-id) err-unauthorized)
        (ok signature-hash)
    )
)

(define-public (batch-store-data (data-list (list 10
    {
    content: (string-utf8 1024),
    description: (string-ascii 256),
    access-level: uint,
})))
    (let ((results (map process-single-store data-list)))
        (asserts! (is-contract-active) err-owner-only)
        (ok results)
    )
)

(define-private (process-single-store (data-item {
    content: (string-utf8 1024),
    description: (string-ascii 256),
    access-level: uint,
}))
    (let (
            (data-id (increment-data-id))
            (content-hash (generate-data-hash (get content data-item)))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (if (<= (get access-level data-item) u3)
            (begin
                (asserts! (map-set data-registry { data-id: data-id } {
                    owner: tx-sender,
                    data-hash: content-hash,
                    timestamp: current-time,
                    verified: true,
                    access-level: (get access-level data-item),
                    description: (get description data-item),
                    expires-at: none,
                    current-version: u0,
                }) err-unauthorized)
                (asserts! (map-set data-content { data-id: data-id } { content: (get content data-item) }) err-unauthorized)

                (var-set total-data-entries (+ (var-get total-data-entries) u1))
                (ok data-id)
            )
            err-unauthorized
        )
    )
)

(define-public (validate-external-hash
        (data-id uint)
        (external-hash (buff 32))
    )
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (stored-hash (get data-hash data-info))
        )
        (asserts! (can-access-data tx-sender data-id) err-unauthorized)
        (ok (is-eq stored-hash external-hash))
    )
)

(define-public (regenerate-hash (data-id uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (new-hash (generate-data-hash (get content content-info)))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                data-hash: new-hash,
                timestamp: current-time,
                verified: true,
            })
        )

        (ok new-hash)
    )
)

(define-public (compare-data-integrity
        (data-id-1 uint)
        (data-id-2 uint)
    )
    (let (
            (data-1 (unwrap! (map-get? data-registry { data-id: data-id-1 })
                err-not-found
            ))
            (data-2 (unwrap! (map-get? data-registry { data-id: data-id-2 })
                err-not-found
            ))
            (hash-1 (get data-hash data-1))
            (hash-2 (get data-hash data-2))
        )
        (asserts!
            (and (can-access-data tx-sender data-id-1) (can-access-data tx-sender data-id-2))
            err-unauthorized
        )
        (ok {
            data-1-id: data-id-1,
            data-2-id: data-id-2,
            hashes-match: (is-eq hash-1 hash-2),
            hash-1: hash-1,
            hash-2: hash-2,
        })
    )
)

(define-read-only (get-data-by-owner (owner principal))
    (ok {
        owner: owner,
        total-entries: (var-get total-data-entries),
    })
)

(define-public (mass-integrity-check
        (start-id uint)
        (end-id uint)
    )
    (let ((check-results (fold check-single-integrity (list start-id) (list))))
        (asserts! (is-authorized-verifier tx-sender) err-unauthorized)
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (<= (- end-id start-id) u50) err-unauthorized)
        (ok check-results)
    )
)

(define-private (check-single-integrity
        (data-id uint)
        (acc (list 50 bool))
    )
    (let ((integrity-result (unwrap-panic (verify-data-integrity data-id))))
        (unwrap-panic (as-max-len? (append acc integrity-result) u50))
    )
)

(define-public (create-data-checkpoint
        (data-ids (list 25 uint))
        (checkpoint-name (string-ascii 64))
    )
    (let (
            (checkpoint-id (increment-data-id))
            (checkpoint-data (fold build-checkpoint-data data-ids u""))
            (checkpoint-hash (generate-data-hash checkpoint-data))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-authorized-verifier tx-sender) err-unauthorized)

        (asserts! (map-set data-registry { data-id: checkpoint-id } {
            owner: tx-sender,
            data-hash: checkpoint-hash,
            timestamp: current-time,
            verified: true,
            access-level: u2,
            description: checkpoint-name,
            expires-at: none,
            current-version: u0,
        }) err-unauthorized)
        (asserts! (map-set data-content { data-id: checkpoint-id } { content: checkpoint-data }) err-unauthorized)

        (var-set total-data-entries (+ (var-get total-data-entries) u1))
        (ok checkpoint-id)
    )
)

(define-private (build-checkpoint-data
        (data-id uint)
        (acc (string-utf8 1024))
    )
    (let ((content-info (map-get? data-content { data-id: data-id })))
        (match content-info
            some-content (let ((new-content (as-max-len? (concat acc (get content some-content)) u1024)))
                (unwrap-panic new-content)
            )
            acc
        )
    )
)

(define-public (verify-checkpoint-integrity
        (checkpoint-id uint)
        (original-data-ids (list 25 uint))
    )
    (let (
            (checkpoint-info (unwrap! (map-get? data-content { data-id: checkpoint-id })
                err-not-found
            ))
            (original-data (fold build-checkpoint-data original-data-ids u""))
            (checkpoint-content (get content checkpoint-info))
        )
        (asserts! (can-access-data tx-sender checkpoint-id) err-unauthorized)
        (ok (is-eq checkpoint-content original-data))
    )
)

(define-read-only (check-data-expiration (data-id uint))
    (ok (is-data-expired data-id))
)

(define-read-only (get-expiration-info (data-id uint))
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (ok {
            data-id: data-id,
            expires-at: (get expires-at data-info),
            is-expired: (is-data-expired data-id),
        })
    )
)

(define-public (set-data-expiration (data-id uint) (expiry-time uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)
        (asserts! (validate-expiration-time expiry-time) err-invalid-expiration)

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                expires-at: (some expiry-time),
                timestamp: current-time,
            })
        )

        (ok true)
    )
)

(define-public (extend-data-expiration (data-id uint) (additional-time uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (current-expiry (get expires-at data-info))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)
        (asserts! (> additional-time u0) err-invalid-expiration)

        (let ((new-expiry (match current-expiry
                some-expiry (+ some-expiry additional-time)
                (+ current-time additional-time)
            )))
            (map-set data-registry { data-id: data-id }
                (merge data-info {
                    expires-at: (some new-expiry),
                    timestamp: current-time,
                })
            )
        )

        (ok true)
    )
)

(define-public (remove-data-expiration (data-id uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                expires-at: none,
                timestamp: current-time,
            })
        )

        (ok true)
    )
)

(define-public (cleanup-expired-data (data-id uint))
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (or (is-eq tx-sender (get owner data-info)) (is-owner tx-sender)) err-unauthorized)
        (asserts! (is-data-expired data-id) err-unauthorized)

        (map-delete data-registry { data-id: data-id })
        (map-delete data-content { data-id: data-id })

        (var-set expired-data-count (+ (var-get expired-data-count) u1))
        (var-set total-data-entries (- (var-get total-data-entries) u1))

        (ok true)
    )
)

(define-public (batch-cleanup-expired (data-ids (list 20 uint)))
    (let ((results (map cleanup-single-expired data-ids)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-owner tx-sender) err-unauthorized)
        (ok results)
    )
)

(define-private (cleanup-single-expired (data-id uint))
    (if (is-data-expired data-id)
        (begin
            (asserts! (map-delete data-registry { data-id: data-id }) err-unauthorized)
            (asserts! (map-delete data-content { data-id: data-id }) err-unauthorized)
            (var-set expired-data-count (+ (var-get expired-data-count) u1))
            (var-set total-data-entries (- (var-get total-data-entries) u1))
            (ok true)
        )
        (ok false)
    )
)

(define-read-only (find-expired-data-range (start-id uint) (end-id uint))
    (let ((check-results (fold check-expiration-in-range (list start-id) (list))))
        (asserts! (<= (- end-id start-id) u50) err-unauthorized)
        (ok check-results)
    )
)

(define-private (check-expiration-in-range (data-id uint) (acc (list 50 { data-id: uint, expired: bool })))
    (let ((is-expired (is-data-expired data-id)))
        (unwrap-panic (as-max-len? (append acc { data-id: data-id, expired: is-expired }) u50))
    )
)

(define-public (auto-cleanup-expired-batch (start-id uint) (count uint))
    (let (
            (cleanup-list (list u0 u1 u2 u3 u4 u5 u6 u7 u8 u9 u10 u11 u12 u13 u14 u15 u16 u17 u18 u19))
            (target-ids (map add-to-base-id cleanup-list))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-owner tx-sender) err-unauthorized)
        (asserts! (<= count u20) err-unauthorized)

        (let ((results (map cleanup-single-expired target-ids)))
            (ok results)
        )
    )
)

(define-private (add-to-base-id (offset uint))
    (+ u0 offset)
)

(define-private (create-version-snapshot (data-id uint) (old-content (string-utf8 1024)) (old-hash (buff 32)) (version-num uint) (reason (string-ascii 128)))
    (let ((current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1)))))
        (map-set data-version-history
            { data-id: data-id, version: version-num }
            {
                content: old-content,
                data-hash: old-hash,
                timestamp: current-time,
                modified-by: tx-sender,
                change-reason: reason,
            }
        )
        (var-set total-versions-created (+ (var-get total-versions-created) u1))
        true
    )
)

(define-read-only (get-version-history (data-id uint) (version uint))
    (map-get? data-version-history { data-id: data-id, version: version })
)

(define-read-only (get-version-metadata (data-id uint))
    (map-get? version-metadata { data-id: data-id })
)

(define-read-only (get-current-version-number (data-id uint))
    (let ((data-info (map-get? data-registry { data-id: data-id })))
        (match data-info
            some-data (ok (get current-version some-data))
            (err u101)
        )
    )
)

(define-public (update-data-with-version
        (data-id uint)
        (new-content (string-utf8 1024))
        (change-reason (string-ascii 128))
    )
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (old-content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (old-content (get content old-content-info))
            (old-hash (get data-hash data-info))
            (current-version (get current-version data-info))
            (new-version (+ current-version u1))
            (new-hash (generate-data-hash new-content))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)
        
        (create-version-snapshot data-id old-content old-hash current-version change-reason)

        (asserts! (map-set data-content { data-id: data-id } { content: new-content }) err-unauthorized)

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                data-hash: new-hash,
                timestamp: current-time,
                verified: false,
                current-version: new-version,
            })
        )

        (let ((metadata (default-to { total-versions: u0, last-version-timestamp: u0 }
                (map-get? version-metadata { data-id: data-id }))))
            (asserts! (map-set version-metadata
                { data-id: data-id }
                {
                    total-versions: (+ (get total-versions metadata) u1),
                    last-version-timestamp: current-time,
                }
            ) err-unauthorized)
        )

        (ok new-version)
    )
)

(define-public (rollback-to-version (data-id uint) (version uint))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (version-info (unwrap! (map-get? data-version-history { data-id: data-id, version: version }) err-version-not-found))
            (current-version (get current-version data-info))
            (rollback-content (get content version-info))
            (rollback-hash (get data-hash version-info))
            (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)
        (asserts! (< version current-version) err-invalid-version)

        (asserts! (map-set data-content { data-id: data-id } { content: rollback-content }) err-unauthorized)

        (map-set data-registry { data-id: data-id }
            (merge data-info {
                data-hash: rollback-hash,
                timestamp: current-time,
                verified: false,
                current-version: (+ current-version u1),
            })
        )

        (ok true)
    )
)

(define-read-only (compare-versions (data-id uint) (version-1 uint) (version-2 uint))
    (let (
            (v1-info (unwrap! (map-get? data-version-history { data-id: data-id, version: version-1 }) err-version-not-found))
            (v2-info (unwrap! (map-get? data-version-history { data-id: data-id, version: version-2 }) err-version-not-found))
        )
        (ok {
            version-1: version-1,
            version-2: version-2,
            hash-1: (get data-hash v1-info),
            hash-2: (get data-hash v2-info),
            hashes-match: (is-eq (get data-hash v1-info) (get data-hash v2-info)),
            timestamp-1: (get timestamp v1-info),
            timestamp-2: (get timestamp v2-info),
        })
    )
)

(define-read-only (get-version-count (data-id uint))
    (let ((metadata (map-get? version-metadata { data-id: data-id })))
        (match metadata
            some-meta (ok (get total-versions some-meta))
            (ok u0)
        )
    )
)

(define-public (list-version-changes (data-id uint) (versions (list 10 uint)))
    (let ((version-list (map get-single-version-info versions)))
        (ok version-list)
    )
)

(define-private (get-single-version-info (version uint))
    {
        version: version,
        exists: (is-some (map-get? data-version-history { data-id: u0, version: version })),
    }
)

(define-read-only (get-version-timeline (data-id uint) (start-version uint) (end-version uint))
    (let (
            (version-range (unwrap-panic (slice? (list u0 u1 u2 u3 u4 u5 u6 u7 u8 u9) start-version (+ (- end-version start-version) u1))))
        )
        (asserts! (<= (- end-version start-version) u10) err-unauthorized)
        (ok version-range)
    )
)

(define-public (verify-version-integrity (data-id uint) (version uint))
    (let (
            (version-info (unwrap! (map-get? data-version-history { data-id: data-id, version: version }) err-version-not-found))
            (stored-hash (get data-hash version-info))
            (content (get content version-info))
            (computed-hash (generate-data-hash content))
        )
        (ok {
            version: version,
            stored-hash: stored-hash,
            computed-hash: computed-hash,
            is-valid: (is-eq stored-hash computed-hash),
        })
    )
)

(define-read-only (get-total-versions-stat)
    (ok {
        total-versions-created: (var-get total-versions-created),
        contract-active: (var-get contract-active),
    })
)

(define-public (delete-version-history (data-id uint) (version uint))
    (let ((data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found)))
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (or (is-eq tx-sender (get owner data-info)) (is-owner tx-sender)) err-unauthorized)
        
        (map-delete data-version-history { data-id: data-id, version: version })
        (ok true)
    )
)

(define-public (create-manual-version (data-id uint) (reason (string-ascii 128)))
    (let (
            (data-info (unwrap! (map-get? data-registry { data-id: data-id }) err-not-found))
            (content-info (unwrap! (map-get? data-content { data-id: data-id }) err-not-found))
            (current-version (get current-version data-info))
            (content (get content content-info))
            (data-hash (get data-hash data-info))
        )
        (asserts! (is-contract-active) err-owner-only)
        (asserts! (is-eq tx-sender (get owner data-info)) err-unauthorized)

        (create-version-snapshot data-id content data-hash current-version reason)

        (asserts! (map-set data-registry { data-id: data-id }
            (merge data-info {
                current-version: (+ current-version u1),
            })
        ) err-unauthorized)

        (let ((metadata (default-to { total-versions: u0, last-version-timestamp: u0 }
                (map-get? version-metadata { data-id: data-id })))
              (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1)))))
            (asserts! (map-set version-metadata
                { data-id: data-id }
                {
                    total-versions: (+ (get total-versions metadata) u1),
                    last-version-timestamp: current-time,
                }
            ) err-unauthorized)
        )

        (ok (+ current-version u1))
    )
)
 
