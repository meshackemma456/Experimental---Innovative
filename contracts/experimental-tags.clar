(define-constant contract-owner tx-sender)
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u104))

(define-data-var current-target uint u0)

(define-map tags-index
    { tag: (string-ascii 64) }
    { ids: (list 50 uint) }
)

(define-private (remove-target (id uint) (acc (list 50 uint)))
    (if (is-eq id (var-get current-target))
        acc
        (unwrap-panic (as-max-len? (append acc id) u50))
    )
)

(define-public (tag-data (data-id uint) (tag (string-ascii 64)))
    (let ((current (default-to { ids: (unwrap-panic (as-max-len? (list) u50)) }
                (map-get? tags-index { tag: tag }))))
        (begin
            (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
            (var-set current-target data-id)
            (let ((ids (get ids current)))
                (let ((new-ids (unwrap-panic (as-max-len? (append (fold remove-target ids (list)) data-id) u50))))
                    (map-set tags-index { tag: tag } { ids: new-ids })
                    (ok true)
                )
            )
        )
    )
)

(define-public (untag-data (data-id uint) (tag (string-ascii 64)))
    (let ((entry (map-get? tags-index { tag: tag })))
        (begin
            (asserts! (is-some entry) err-not-found)
            (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
            (var-set current-target data-id)
            (let ((ids (get ids (unwrap-panic entry))))
                (let ((new-ids (fold remove-target ids (list))))
                    (map-set tags-index { tag: tag } { ids: new-ids })
                    (ok true)
                )
            )
        )
    )
)

(define-read-only (get-tagged (tag (string-ascii 64)))
    (let ((entry (map-get? tags-index { tag: tag })))
        (match entry
            some-entry (get ids some-entry)
            (unwrap-panic (as-max-len? (list) u50))
        )
    )
)

(define-private (remove-one (id uint) (acc (list 50 uint)))
    (begin
        (var-set current-target id)
        (fold remove-target acc (list))
    )
)

(define-private (prepare-tagging (id uint) (acc (list 50 uint)))
    (begin
        (var-set current-target id)
        (let ((cleaned (fold remove-target acc (list))))
            (unwrap-panic (as-max-len? (append cleaned id) u50))
        )
    )
)

(define-public (tag-data-batch (data-ids (list 50 uint)) (tag (string-ascii 64)))
    (let ((current (default-to { ids: (unwrap-panic (as-max-len? (list) u50)) }
                (map-get? tags-index { tag: tag }))))
        (begin
            (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
            (let ((ids (get ids current)))
                (let ((new-ids (fold prepare-tagging data-ids ids)))
                    (map-set tags-index { tag: tag } { ids: new-ids })
                    (ok true)
                )
            )
        )
    )
)

(define-public (untag-data-batch (data-ids (list 50 uint)) (tag (string-ascii 64)))
    (let ((entry (map-get? tags-index { tag: tag })))
        (begin
            (asserts! (is-some entry) err-not-found)
            (asserts! (is-eq tx-sender contract-owner) err-unauthorized)
            (let ((ids (get ids (unwrap-panic entry))))
                (let ((new-ids (fold remove-one data-ids ids)))
                    (map-set tags-index { tag: tag } { ids: new-ids })
                    (ok true)
                )
            )
        )
    )
)
