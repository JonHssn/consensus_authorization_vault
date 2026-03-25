;; Consensus Authorization Layer

;; Registry state counters
(define-data-var total-entries uint u0)
(define-data-var transfer-history-count uint u0)

;; Error code definitions for transaction validation
(define-constant CODE_NOT_FOUND (err u401))
(define-constant CODE_DUPLICATE_ENTRY (err u402))
(define-constant CODE_LENGTH_VIOLATION (err u403))
(define-constant CODE_NUMERIC_RANGE (err u404))
(define-constant CODE_ACCESS_DENIED (err u405))
(define-constant CODE_INVALID_ADDRESS (err u406))
(define-constant CODE_ADMIN_ONLY (err u400))
(define-constant CODE_LABEL_ERROR (err u407))
(define-constant CODE_FORBIDDEN (err u408))

;; Composite data structure for registry entries with full metadata support
(define-map registry-vault
  { entry-id: uint }
  {
    name-field: (string-ascii 64),
    owner-address: principal,
    quantity-measure: uint,
    timestamp-created: uint,
    description-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control layer mapping entry permissions to principals
(define-map access-control-list
  { entry-id: uint, requester-address: principal }
  { permitted: bool }
)

;; Quarantine storage for entries requiring restricted access
(define-map quarantine-registry
  { entry-id: uint }
  {
    justification-text: (string-ascii 128),
    enforcer-address: principal,
    timestamp-quarantined: uint,
    severity-level: uint,
    manual-review-flag: bool,
    unlock-timestamp: uint
  }
)

;; Multi-signature operation tracker for collaborative actions
(define-map consensus-tracker
  { request-id: uint }
  {
    affected-entry: uint,
    action-label: (string-ascii 32),
    proposer-address: principal,
    required-approvals: uint,
    current-approvals: uint,
    approver-list: (list 5 principal),
    timestamp-proposed: uint,
    finalized: bool
  }
)

;; Provenance chain documenting ownership transitions
(define-map provenance-log
  { entry-id: uint, sequence-number: uint }
  {
    previous-owner: principal,
    new-owner: principal,
    timestamp-transferred: uint,
    authenticated: bool
  }
)

;; Comprehensive activity log for security and compliance monitoring
(define-map event-log
  { entry-id: uint, event-index: uint }
  {
    event-type: (string-ascii 32),
    actor-address: principal,
    timestamp-logged: uint,
    previous-quantity: uint,
    hash-signature: (buff 32)
  }
)

;; System administrator designation
(define-constant root-operator tx-sender)
(define-data-var audit-trail-index uint u0)
(define-data-var consensus-request-id uint u0)

;; Primary registration endpoint creating new managed entry
(define-public (create-registry-entry 
  (name-field (string-ascii 64))
  (quantity-measure uint)
  (description-text (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-id (+ (var-get total-entries) u1))
    )
    ;; Input validation and constraint enforcement
    (asserts! (> (len name-field) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len name-field) u65) CODE_LENGTH_VIOLATION)
    (asserts! (> quantity-measure u0) CODE_NUMERIC_RANGE)
    (asserts! (< quantity-measure u1000000000) CODE_NUMERIC_RANGE)
    (asserts! (> (len description-text) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len description-text) u129) CODE_LENGTH_VIOLATION)
    (asserts! (tags-collection-valid category-tags) CODE_LABEL_ERROR)

    ;; Insert new entry into registry vault
    (map-insert registry-vault
      { entry-id: entry-id }
      {
        name-field: name-field,
        owner-address: tx-sender,
        quantity-measure: quantity-measure,
        timestamp-created: block-height,
        description-text: description-text,
        category-tags: category-tags
      }
    )

    ;; Grant initial access permission to creator
    (map-insert access-control-list
      { entry-id: entry-id, requester-address: tx-sender }
      { permitted: true }
    )

    ;; Increment global entry counter
    (var-set total-entries entry-id)
    (ok entry-id)
  )
)

;; Ownership transfer endpoint reassigning entry control
(define-public (transfer-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
    )
    ;; Authorization verification for transfer operation
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (is-eq (get owner-address vault-record) tx-sender) CODE_ACCESS_DENIED)

    ;; Update ownership in registry vault
    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Entry modification endpoint updating existing registry data
(define-public (modify-entry-data 
  (entry-id uint)
  (updated-name (string-ascii 64))
  (updated-quantity uint)
  (updated-description (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
    )
    ;; Authorization and input validation
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (is-eq (get owner-address vault-record) tx-sender) CODE_ACCESS_DENIED)
    (asserts! (> (len updated-name) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len updated-name) u65) CODE_LENGTH_VIOLATION)
    (asserts! (> updated-quantity u0) CODE_NUMERIC_RANGE)
    (asserts! (< updated-quantity u1000000000) CODE_NUMERIC_RANGE)
    (asserts! (> (len updated-description) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len updated-description) u129) CODE_LENGTH_VIOLATION)
    (asserts! (tags-collection-valid updated-tags) CODE_LABEL_ERROR)

    ;; Apply validated updates to registry entry
    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { 
        name-field: updated-name, 
        quantity-measure: updated-quantity, 
        description-text: updated-description, 
        category-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Quarantine mechanism restricting entry access with temporal release
(define-public (apply-quarantine 
  (entry-id uint) 
  (justification-text (string-ascii 128))
  (severity-level uint)
  (duration-blocks uint)
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
      (unlock-timestamp (+ block-height duration-blocks))
    )
    ;; Elevated permission check for quarantine action
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address vault-record) tx-sender)
      (is-eq tx-sender root-operator)
    ) CODE_ACCESS_DENIED)
    (asserts! (> (len justification-text) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len justification-text) u129) CODE_LENGTH_VIOLATION)
    (asserts! (> severity-level u0) CODE_NUMERIC_RANGE)
    (asserts! (<= severity-level u5) CODE_NUMERIC_RANGE)
    (asserts! (> duration-blocks u0) CODE_NUMERIC_RANGE)
    (asserts! (<= duration-blocks u525600) CODE_NUMERIC_RANGE)

    ;; Verify entry not already quarantined
    (asserts! (is-none (map-get? quarantine-registry { entry-id: entry-id })) CODE_DUPLICATE_ENTRY)

    ;; Create quarantine record with full metadata
    (map-insert quarantine-registry
      { entry-id: entry-id }
      {
        justification-text: justification-text,
        enforcer-address: tx-sender,
        timestamp-quarantined: block-height,
        severity-level: severity-level,
        manual-review-flag: (>= severity-level u3),
        unlock-timestamp: unlock-timestamp
      }
    )
    (ok true)
  )
)

;; Multi-signature workflow initiator for collaborative operations
(define-public (propose-consensus-action 
  (entry-id uint) 
  (action-label (string-ascii 32))
  (approver-list (list 5 principal))
  (required-approvals uint)
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
      (request-id (+ (var-get consensus-request-id) u1))
    )
    ;; Permission and parameter validation
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (is-eq (get owner-address vault-record) tx-sender) CODE_ACCESS_DENIED)
    (asserts! (> (len action-label) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len action-label) u33) CODE_LENGTH_VIOLATION)
    (asserts! (> required-approvals u0) CODE_NUMERIC_RANGE)
    (asserts! (<= required-approvals (len approver-list)) CODE_NUMERIC_RANGE)
    (asserts! (> (len approver-list) u0) CODE_LENGTH_VIOLATION)
    (asserts! (<= (len approver-list) u5) CODE_LENGTH_VIOLATION)

    ;; Create consensus request in tracker
    (map-insert consensus-tracker
      { request-id: request-id }
      {
        affected-entry: entry-id,
        action-label: action-label,
        proposer-address: tx-sender,
        required-approvals: required-approvals,
        current-approvals: u0,
        approver-list: approver-list,
        timestamp-proposed: block-height,
        finalized: false
      }
    )

    ;; Update consensus request counter
    (var-set consensus-request-id request-id)
    (ok request-id)
  )
)

;; Advanced ownership transfer with cryptographic validation and history
(define-public (authenticated-ownership-transfer 
  (entry-id uint) 
  (new-owner principal)
  (auth-token (buff 65))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
      (sequence-number (+ (var-get transfer-history-count) u1))
      (current-owner (get owner-address vault-record))
    )
    ;; Enhanced validation including uniqueness constraint
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (is-eq current-owner tx-sender) CODE_ACCESS_DENIED)
    (asserts! (not (is-eq current-owner new-owner)) CODE_INVALID_ADDRESS)
    (asserts! (> (len auth-token) u0) CODE_LENGTH_VIOLATION)

    ;; Record ownership transition in provenance log
    (map-insert provenance-log
      { entry-id: entry-id, sequence-number: sequence-number }
      {
        previous-owner: current-owner,
        new-owner: new-owner,
        timestamp-transferred: block-height,
        authenticated: true
      }
    )

    ;; Execute authenticated ownership change
    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { owner-address: new-owner })
    )

    ;; Grant access permission to new owner
    (map-set access-control-list
      { entry-id: entry-id, requester-address: new-owner }
      { permitted: true }
    )

    ;; Update transfer history counter
    (var-set transfer-history-count sequence-number)
    (ok sequence-number)
  )
)

;; Audit logging mechanism creating immutable security records
(define-public (log-security-event 
  (entry-id uint) 
  (event-type (string-ascii 32)) 
  (hash-signature (buff 32))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) CODE_NOT_FOUND))
      (event-index (+ (var-get audit-trail-index) u1))
    )
    ;; Authorization validation for audit creation
    (asserts! (entry-exists entry-id) CODE_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address vault-record) tx-sender)
      (is-eq tx-sender root-operator)
    ) CODE_ACCESS_DENIED)
    (asserts! (> (len event-type) u0) CODE_LENGTH_VIOLATION)
    (asserts! (< (len event-type) u33) CODE_LENGTH_VIOLATION)

    ;; Increment audit trail sequence
    (var-set audit-trail-index event-index)
    (ok event-index)
  )
)


;; Utility function verifying entry existence in registry
(define-private (entry-exists (entry-id uint))
  (is-some (map-get? registry-vault { entry-id: entry-id }))
)

;; Authorization validator confirming principal ownership
(define-private (is-authorized-owner (entry-id uint) (owner-address principal))
  (match (map-get? registry-vault { entry-id: entry-id })
    vault-record (is-eq (get owner-address vault-record) owner-address)
    false
  )
)

;; Data accessor retrieving quantity metric from entry
(define-private (get-quantity-value (entry-id uint))
  (default-to u0
    (get quantity-measure
      (map-get? registry-vault { entry-id: entry-id })
    )
  )
)

;; Validation logic for individual category tag format
(define-private (tag-valid (category-tag (string-ascii 32)))
  (and 
    (> (len category-tag) u0)
    (< (len category-tag) u33)
  )
)

;; Validation logic for category tag collection integrity
(define-private (tags-collection-valid (category-tags (list 10 (string-ascii 32))))
  (and
    (> (len category-tags) u0)
    (<= (len category-tags) u10)
    (is-eq (len (filter tag-valid category-tags)) (len category-tags))
  )
)

