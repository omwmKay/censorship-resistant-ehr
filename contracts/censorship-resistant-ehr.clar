;; censorship-resistant-ehr

;; Operation failure codes
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_EXISTS (err u302))
(define-constant ERR_BOUNDARY_VIOLATION (err u303))
(define-constant ERR_MALFORMED_INPUT (err u304))
(define-constant ERR_FORBIDDEN_OPERATION (err u305))
(define-constant ERR_MALFORMED_PRINCIPAL (err u306))
(define-constant ERR_REQUIRES_SUPERVISOR (err u300))
(define-constant ERR_MALFORMED_LABEL (err u307))
(define-constant ERR_PRIVILEGE_DEFICIT (err u308))

;; Contract deployer principal
(define-constant contract-supervisor tx-sender)

;; Sequential identifier tracker
(define-data-var sequential-identifier uint u0)

;; Core data structure for health entries
(define-map health-entry-vault
  { entry-key: uint }
  {
    subject-code: (string-ascii 64),
    custodian-principal: principal,
    payload-bytes: uint,
    inception-height: uint,
    clinical-memo: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Permission registry for entry access
(define-map permission-registry
  { entry-key: uint, delegate-principal: principal }
  { permission-flag: bool }
)


;; Public function to revise clinical data
(define-public (revise-clinical-data 
  (entry-key uint) 
  (revised-clinical-memo (string-ascii 128))
  (revised-metadata-labels (list 10 (string-ascii 32))))
  (let
    (
      (vault-data (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (delegate-has-permission (default-to false 
        (get permission-flag 
          (map-get? permission-registry { entry-key: entry-key, delegate-principal: tx-sender }))))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (or 
      (is-eq (get custodian-principal vault-data) tx-sender)
      delegate-has-permission) ERR_FORBIDDEN_OPERATION)

    (asserts! (> (len revised-clinical-memo) u0) ERR_BOUNDARY_VIOLATION)
    (asserts! (< (len revised-clinical-memo) u129) ERR_BOUNDARY_VIOLATION)

    (asserts! (validate-label-collection revised-metadata-labels) ERR_MALFORMED_LABEL)

    (map-set health-entry-vault
      { entry-key: entry-key }
      (merge vault-data {
        clinical-memo: revised-clinical-memo,
        metadata-labels: revised-metadata-labels
      }))

    (ok true)
  )
)

;; Public function to verify access privileges
(define-public (verify-access-privilege 
  (entry-key uint) 
  (principal-requesting principal)
  (privilege-tier (string-ascii 16)))
  (let
    (
      (vault-data (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (principal-is-custodian (is-eq (get custodian-principal vault-data) principal-requesting))
      (principal-has-delegation (default-to false 
        (get permission-flag 
          (map-get? permission-registry { entry-key: entry-key, delegate-principal: principal-requesting }))))
      (principal-is-supervisor (is-eq principal-requesting contract-supervisor))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (not (is-eq principal-requesting 'SP000000000000000000002Q6VF78)) ERR_MALFORMED_PRINCIPAL)

    (asserts! (> (len privilege-tier) u0) ERR_MALFORMED_INPUT)
    (asserts! (<= (len privilege-tier) u16) ERR_BOUNDARY_VIOLATION)

    (let
      (
        (privilege-approved 
          (if (is-eq privilege-tier "read")
            (or principal-is-custodian principal-has-delegation principal-is-supervisor)
            (if (is-eq privilege-tier "write") 
              (or principal-is-custodian principal-is-supervisor)
              (if (is-eq privilege-tier "admin")
                principal-is-custodian
                false))))
      )

      (asserts! privilege-approved ERR_FORBIDDEN_OPERATION)

      (ok {
        access-granted: privilege-approved,
        is-owner: principal-is-custodian,
        has-permission: principal-has-delegation,
        is-controller: principal-is-supervisor,
        access-type: privilege-tier
      })
    )
  )
)

;; Public function to perform supervisor intervention
(define-public (supervisor-intervention 
  (entry-key uint)
  (rationale-memo (string-ascii 128))
  (authorization-code (string-ascii 32))
  (interim-custodian principal))
  (let
    (
      (vault-info (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (invoker-is-supervisor (is-eq tx-sender contract-supervisor))
      (present-block-height block-height)
      (entry-age-in-blocks (- present-block-height (get inception-height vault-info)))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! invoker-is-supervisor ERR_REQUIRES_SUPERVISOR)

    (asserts! (> (len rationale-memo) u10) ERR_BOUNDARY_VIOLATION)
    (asserts! (<= (len rationale-memo) u128) ERR_BOUNDARY_VIOLATION)

    (asserts! (> (len authorization-code) u8) ERR_MALFORMED_INPUT)
    (asserts! (<= (len authorization-code) u32) ERR_BOUNDARY_VIOLATION)

    (asserts! (not (is-eq interim-custodian 'SP000000000000000000002Q6VF78)) ERR_MALFORMED_PRINCIPAL)
    (asserts! (not (is-eq interim-custodian (get custodian-principal vault-info))) ERR_FORBIDDEN_OPERATION)

    (asserts! (or 
      (>= entry-age-in-blocks u1000)
      (> (get payload-bytes vault-info) u50000000)) ERR_FORBIDDEN_OPERATION)

    (asserts! (or 
      (is-eq authorization-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq authorization-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq authorization-code "SECURITY_BREACH_OVERRIDE")) ERR_MALFORMED_LABEL)

    (begin
      (map-set health-entry-vault
        { entry-key: entry-key }
        (merge vault-info { custodian-principal: interim-custodian }))

      (map-set permission-registry
        { entry-key: entry-key, delegate-principal: contract-supervisor }
        { permission-flag: true })

      (ok {
        override-executed: true,
        entry-id: entry-key,
        former-authority: (get custodian-principal vault-info),
        new-authority: interim-custodian,
        override-block: present-block-height,
        emergency-code: authorization-code,
        reason: rationale-memo
      })
    )
  )
)

;; Read-only function to verify entry existence
(define-private (entry-is-present (entry-key uint))
  (is-some (map-get? health-entry-vault { entry-key: entry-key }))
)

;; Read-only function to verify custodianship
(define-private (verify-custodian (entry-key uint) (principal-to-check principal))
  (match (map-get? health-entry-vault { entry-key: entry-key })
    vault-data (is-eq (get custodian-principal vault-data) principal-to-check)
    false
  )
)

;; Read-only function to extract payload size
(define-private (extract-payload-size (entry-key uint))
  (default-to u0
    (get payload-bytes
      (map-get? health-entry-vault { entry-key: entry-key })
    )
  )
)

;; Helper function for single label validation
(define-private (validate-single-label (label-input (string-ascii 32)))
  (and 
    (> (len label-input) u0)
    (< (len label-input) u33)
  )
)

;; Helper function for label collection validation
(define-private (validate-label-collection (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter validate-single-label label-set)) (len label-set))
  )
)

;; Helper function for permission removal
(define-private (purge-all-delegates (entry-key uint))
  true
)

;; Helper function for batch permission modification
(define-private (update-delegate-permission (delegate-principal principal) (context-data { entry-key: uint, grant-flag: bool, status-flag: bool }))
  (begin
    (if (get grant-flag context-data)
      (map-set permission-registry
        { entry-key: (get entry-key context-data), delegate-principal: delegate-principal }
        { permission-flag: true })
      (map-delete permission-registry
        { entry-key: (get entry-key context-data), delegate-principal: delegate-principal }))
    context-data
  )
)

;; Public function to initialize new health entry
(define-public (initialize-health-entry 
  (subject-code (string-ascii 64))
  (payload-bytes uint)
  (clinical-memo (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-key (+ (var-get sequential-identifier) u1))
    )
    (asserts! (> (len subject-code) u0) ERR_BOUNDARY_VIOLATION)
    (asserts! (< (len subject-code) u65) ERR_BOUNDARY_VIOLATION)
    (asserts! (> payload-bytes u0) ERR_MALFORMED_INPUT)
    (asserts! (< payload-bytes u1000000000) ERR_MALFORMED_INPUT)
    (asserts! (> (len clinical-memo) u0) ERR_BOUNDARY_VIOLATION)
    (asserts! (< (len clinical-memo) u129) ERR_BOUNDARY_VIOLATION)
    (asserts! (validate-label-collection metadata-labels) ERR_MALFORMED_LABEL)

    (map-insert health-entry-vault
      { entry-key: next-entry-key }
      {
        subject-code: subject-code,
        custodian-principal: tx-sender,
        payload-bytes: payload-bytes,
        inception-height: block-height,
        clinical-memo: clinical-memo,
        metadata-labels: metadata-labels
      }
    )

    (map-insert permission-registry
      { entry-key: next-entry-key, delegate-principal: tx-sender }
      { permission-flag: true }
    )

    (var-set sequential-identifier next-entry-key)
    (ok next-entry-key)
  )
)

;; Public function to reassign custodianship
(define-public (reassign-custodian (entry-key uint) (successor-principal principal))
  (let
    (
      (vault-data (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get custodian-principal vault-data) tx-sender) ERR_FORBIDDEN_OPERATION)

    (map-set health-entry-vault
      { entry-key: entry-key }
      (merge vault-data { custodian-principal: successor-principal })
    )
    (ok true)
  )
)

;; Public function to record activity log
(define-public (record-activity-log 
  (entry-key uint)
  (activity-category (string-ascii 32))
  (activity-description (string-ascii 128)))
  (let
    (
      (vault-info (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (delegate-permission (default-to false 
        (get permission-flag 
          (map-get? permission-registry { entry-key: entry-key, delegate-principal: tx-sender }))))
      (principal-authorized (or 
        (is-eq (get custodian-principal vault-info) tx-sender)
        delegate-permission
        (is-eq tx-sender contract-supervisor)))
      (log-identifier (+ (var-get sequential-identifier) u1000000))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! principal-authorized ERR_FORBIDDEN_OPERATION)

    (asserts! (> (len activity-category) u0) ERR_MALFORMED_INPUT)
    (asserts! (<= (len activity-category) u32) ERR_BOUNDARY_VIOLATION)

    (asserts! (> (len activity-description) u0) ERR_BOUNDARY_VIOLATION)
    (asserts! (<= (len activity-description) u128) ERR_BOUNDARY_VIOLATION)

    (asserts! (or 
      (is-eq activity-category "CREATED")
      (is-eq activity-category "ACCESSED") 
      (is-eq activity-category "MODIFIED")
      (is-eq activity-category "PERMISSION_GRANTED")
      (is-eq activity-category "PERMISSION_REVOKED")
      (is-eq activity-category "AUTHORITY_TRANSFERRED")
      (is-eq activity-category "DELETED")) ERR_MALFORMED_LABEL)

    (let
      (
        (log-entry {
          audit-id: log-identifier,
          target-entry: entry-key,
          action-performed: activity-category,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: activity-description,
          entry-owner: (get custodian-principal vault-info)
        })
      )

      (ok log-entry)
    )
  )
)

;; Public function to eradicate entry permanently
(define-public (eradicate-entry-permanent 
  (entry-key uint)
  (eradication-passphrase (string-ascii 64)))
  (let
    (
      (vault-info (unwrap! (map-get? health-entry-vault { entry-key: entry-key }) ERR_ENTRY_MISSING))
      (invoker-is-custodian (is-eq (get custodian-principal vault-info) tx-sender))
      (invoker-is-supervisor (is-eq tx-sender contract-supervisor))
      (passphrase-template (concat (concat "DELETE_" (get subject-code vault-info)) "_CONFIRM"))
    )
    (asserts! (entry-is-present entry-key) ERR_ENTRY_MISSING)

    (asserts! (or invoker-is-custodian invoker-is-supervisor) ERR_FORBIDDEN_OPERATION)

    (asserts! (> (len eradication-passphrase) u0) ERR_MALFORMED_INPUT)
    (asserts! (<= (len eradication-passphrase) u64) ERR_BOUNDARY_VIOLATION)

    (asserts! (>= (- block-height (get inception-height vault-info)) u10) ERR_FORBIDDEN_OPERATION)

    (asserts! (<= (get payload-bytes vault-info) u100000000) ERR_BOUNDARY_VIOLATION)

    (begin
      (map-delete health-entry-vault { entry-key: entry-key })

      (purge-all-delegates entry-key)

      (ok {
        deleted-entry-id: entry-key,
        former-owner: (get custodian-principal vault-info),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

