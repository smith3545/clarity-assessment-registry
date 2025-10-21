;; assessment-repository-node
;; Root authority principal identifier
(define-constant root-authority-principal tx-sender)

;; Error response codes for transaction failures
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_LIMIT_EXCEEDED (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_AUTH_FAILED (err u406))
(define-constant ERR_INVALID_TAG (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_ROOT_ONLY (err u400))

;; Global counter for record tracking
(define-data-var total-record-count uint u0)

;; Permission mapping for access control
(define-map access-permission-registry
  { record-id: uint, requesting-principal: principal }
  { has-permission: bool }
)

;; Primary data structure for record storage
(define-map record-data-storage
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-principal: principal,
    data-size: uint,
    creation-block: uint,
    description-text: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Validation helper for tag strings
(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Batch validation for tag collections
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; Check if record exists in storage
(define-private (check-record-exists (record-id uint))
  (is-some (map-get? record-data-storage { record-id: record-id }))
)

;; Verify owner permissions for record
(define-private (verify-record-owner (record-id uint) (owner-principal principal))
  (match (map-get? record-data-storage { record-id: record-id })
    record-data (is-eq (get owner-principal record-data) owner-principal)
    false
  )
)

;; Extract data size from record
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? record-data-storage { record-id: record-id })
    )
  )
)

;; Record creation with full metadata
(define-public (create-new-record 
  (identifier-string (string-ascii 64))
  (data-size uint)
  (description-text (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    (asserts! (> (len identifier-string) u0) ERR_INVALID_INPUT)
    (asserts! (< (len identifier-string) u65) ERR_INVALID_INPUT)
    (asserts! (> data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len description-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len description-text) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-collection tag-list) ERR_INVALID_TAG)

    (map-insert record-data-storage
      { record-id: new-record-id }
      {
        identifier-string: identifier-string,
        owner-principal: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        description-text: description-text,
        tag-list: tag-list
      }
    )

    (map-insert access-permission-registry
      { record-id: new-record-id, requesting-principal: tx-sender }
      { has-permission: true }
    )

    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Transfer record ownership to new principal
(define-public (transfer-record-ownership (record-id uint) (new-owner-principal principal))
  (let
    (
      (current-record-data (unwrap! (map-get? record-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal current-record-data) tx-sender) ERR_UNAUTHORIZED)

    (map-set record-data-storage
      { record-id: record-id }
      (merge current-record-data { owner-principal: new-owner-principal })
    )
    (ok true)
  )
)

;; Update record metadata fields
(define-public (update-record-details 
  (record-id uint)
  (new-identifier-string (string-ascii 64))
  (new-data-size uint)
  (new-description-text (string-ascii 128))
  (new-tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record-data (unwrap! (map-get? record-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal existing-record-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-identifier-string) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-identifier-string) u65) ERR_INVALID_INPUT)
    (asserts! (> new-data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< new-data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len new-description-text) u0) ERR_INVALID_INPUT)
    (asserts! (< (len new-description-text) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tag-collection new-tag-list) ERR_INVALID_TAG)

    (map-set record-data-storage
      { record-id: record-id }
      (merge existing-record-data { 
        identifier-string: new-identifier-string, 
        data-size: new-data-size, 
        description-text: new-description-text, 
        tag-list: new-tag-list 
      })
    )
    (ok true)
  )
)

;; Grant time-limited access permissions with role hierarchy
(define-public (grant-timed-access 
  (record-id uint)
  (grantee-principal principal)
  (duration-blocks uint)
  (permission-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? record-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (record-owner (get owner-principal record-data))
      (expiration-block (+ block-height duration-blocks))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender record-owner) 
      (is-eq tx-sender root-authority-principal)
    ) ERR_UNAUTHORIZED)

    (asserts! (> duration-blocks u0) ERR_INVALID_INPUT)
    (asserts! (<= duration-blocks u1440) ERR_INVALID_INPUT)
    (asserts! (and (>= permission-level u1) (<= permission-level u3)) ERR_PERMISSION_DENIED)

    (asserts! (not (is-eq grantee-principal tx-sender)) ERR_AUTH_FAILED)

    (let
      (
        (basic-access (>= permission-level u1))
        (modify-access (>= permission-level u2))
        (admin-access (>= permission-level u3))
      )

      (if admin-access
        (asserts! (is-eq tx-sender root-authority-principal) ERR_ROOT_ONLY)
        true
      )

      (map-set access-permission-registry
        { record-id: record-id, requesting-principal: grantee-principal }
        { has-permission: basic-access }
      )

      (let
        (
          (access-metadata {
            granted-by: tx-sender,
            granted-at: block-height,
            expires-at: expiration-block,
            permission-level: permission-level,
            record-size: (get data-size record-data)
          })
        )

        (let
          (
            (size-threshold (if (is-eq permission-level u3) 
              u1000000000
              (if (is-eq permission-level u2)
                u100000
                u10000
              )
            ))
            (current-size (get data-size record-data))
          )

          (asserts! (<= current-size size-threshold) ERR_LIMIT_EXCEEDED)

          (asserts! (> expiration-block block-height) ERR_INVALID_INPUT)

          (let
            (
              (risk-score (+ 
                (* permission-level u10)
                (if (> duration-blocks u720) u50 u0)
                (if (> current-size u50000) u30 u0)
              ))
            )

            (asserts! (< risk-score u150) ERR_PERMISSION_DENIED)

            (ok { 
              access-granted: true,
              grantee-principal: grantee-principal,
              permission-level: permission-level,
              duration-blocks: duration-blocks,
              expiration-block: expiration-block,
              risk-score: risk-score,
              grant-block: block-height,
              granted-by-owner: tx-sender
            })
          )
        )
      )
    )
  )
)

;; Multi-factor authentication for critical operations
(define-public (verify-multifactor-auth 
  (record-id uint)
  (auth-token uint)
  (expected-size-range uint)
)
  (let
    (
      (record-data (unwrap! (map-get? record-data-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-size (get data-size record-data))
      (record-owner (get owner-principal record-data))
      (creation-block (get creation-block record-data))
      (computed-hash (+ record-id current-size block-height))
    )
    (asserts! (check-record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-owner tx-sender) ERR_UNAUTHORIZED)

    (asserts! (> auth-token u0) ERR_INVALID_INPUT)
    (asserts! (< auth-token u999999) ERR_INVALID_INPUT)
    (asserts! (> expected-size-range u0) ERR_LIMIT_EXCEEDED)

    (asserts! 
      (and 
        (>= current-size (- expected-size-range u1000))
        (<= current-size (+ expected-size-range u1000))
      ) 
      ERR_LIMIT_EXCEEDED
    )

    (asserts! (> block-height creation-block) ERR_INVALID_INPUT)

    (asserts! 
      (is-eq 
        (mod auth-token u1000) 
        (mod computed-hash u1000)
      ) 
      ERR_AUTH_FAILED
    )

    (map-set access-permission-registry
      { record-id: record-id, requesting-principal: tx-sender }
      { has-permission: true }
    )

    (ok { 
      authenticated: true, 
      hash-signature: computed-hash, 
      authentication-height: block-height 
    })
  )
)

;; Recursive audit scanner for integrity checks
(define-private (audit-record-integrity 
  (record-id uint) 
  (audit-accumulator { total-scanned: uint, anomalies-found: uint, size-limit: uint, max-record-id: uint })
)
  (if (> record-id (get max-record-id audit-accumulator))
    audit-accumulator
    (let
      (
        (record-data (map-get? record-data-storage { record-id: record-id }))
      )
      (match record-data
        found-record
        (let
          (
            (size-value (get data-size found-record))
            (created-at (get creation-block found-record))
            (has-anomaly (or 
              (> size-value (get size-limit audit-accumulator))
              (< created-at (- block-height u1000))
              (< (len (get identifier-string found-record)) u5)
            ))
          )
          { 
            total-scanned: (+ (get total-scanned audit-accumulator) u1),
            anomalies-found: (if has-anomaly 
              (+ (get anomalies-found audit-accumulator) u1)
              (get anomalies-found audit-accumulator)),
            size-limit: (get size-limit audit-accumulator),
            max-record-id: (get max-record-id audit-accumulator)
          }
        )
        { 
          total-scanned: (+ (get total-scanned audit-accumulator) u1),
          anomalies-found: (+ (get anomalies-found audit-accumulator) u1),
          size-limit: (get size-limit audit-accumulator),
          max-record-id: (get max-record-id audit-accumulator)
        }
      )
    )
  )
)

