;; title: legal_document_authentication
;; version: 1.0.0
;; summary: Smart contract for Legal Document Authentication

(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-NOT-FOUND (err u101))
(define-constant ERR-ALREADY-EXISTS (err u102))
(define-constant ERR-INVALID-HASH (err u103))
(define-constant ERR-REVOKED (err u104))
(define-constant ERR-EXPIRED (err u105))

(define-constant DOCUMENT-VALIDITY-PERIOD u52560)

(define-data-var contract-owner principal tx-sender)
(define-data-var total-documents uint u0)

(define-map documents
  { document-id: (buff 32) }
  {
    hash: (buff 32),
    owner: principal,
    authenticator: principal,
    created-block: uint,
    status: (string-ascii 20),
    document-type: (string-ascii 50),
    expiration-block: uint,
    metadata: (string-ascii 256)
  }
)

(define-map document-signatures
  { document-id: (buff 32), signer: principal }
  {
    signature: (buff 65),
    signed-block: uint,
    valid: bool
  }
)

(define-map authenticators
  { authenticator: principal }
  {
    authorized: bool,
    created-block: uint,
    revocation-block: uint
  }
)

(define-map document-revocations
  { document-id: (buff 32) }
  {
    revoked-by: principal,
    revocation-block: uint,
    reason: (string-ascii 200)
  }
)

(define-public (register-authenticator (new-authenticator principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? authenticators { authenticator: new-authenticator })) ERR-ALREADY-EXISTS)
    (map-set authenticators
      { authenticator: new-authenticator }
      {
        authorized: true,
        created-block: burn-block-height,
        revocation-block: u0
      }
    )
    (ok true)
  )
)

(define-public (authenticate-document
  (document-id (buff 32))
  (document-hash (buff 32))
  (document-type (string-ascii 50))
  (metadata (string-ascii 256))
)
  (begin
    (asserts! (is-some (map-get? authenticators { authenticator: tx-sender })) ERR-UNAUTHORIZED)
    (asserts! (is-none (map-get? documents { document-id: document-id })) ERR-ALREADY-EXISTS)
    (asserts! (> (len document-hash) u0) ERR-INVALID-HASH)
    
    (map-set documents
      { document-id: document-id }
      {
        hash: document-hash,
        owner: tx-sender,
        authenticator: tx-sender,
        created-block: burn-block-height,
        status: "authenticated",
        document-type: document-type,
        expiration-block: (+ burn-block-height DOCUMENT-VALIDITY-PERIOD),
        metadata: metadata
      }
    )
    (var-set total-documents (+ (var-get total-documents) u1))
    (ok document-id)
  )
)

(define-public (add-signature
  (document-id (buff 32))
  (signer principal)
  (signature (buff 65))
)
  (begin
    (asserts! (is-some (map-get? documents { document-id: document-id })) ERR-NOT-FOUND)
    (let ((doc (unwrap! (map-get? documents { document-id: document-id }) ERR-NOT-FOUND)))
      (asserts! (not (is-eq (get status doc) "revoked")) ERR-REVOKED)
      (asserts! (< burn-block-height (get expiration-block doc)) ERR-EXPIRED)
      
      (map-set document-signatures
        { document-id: document-id, signer: signer }
        {
          signature: signature,
          signed-block: burn-block-height,
          valid: true
        }
      )
      (ok true)
    )
  )
)

(define-public (revoke-document
  (document-id (buff 32))
  (reason (string-ascii 200))
)
  (begin
    (asserts! (is-some (map-get? documents { document-id: document-id })) ERR-NOT-FOUND)
    (let ((doc (unwrap! (map-get? documents { document-id: document-id }) ERR-NOT-FOUND)))
      (asserts! (or (is-eq tx-sender (get owner doc)) (is-eq tx-sender (var-get contract-owner))) ERR-UNAUTHORIZED)
      
      (map-set document-revocations
        { document-id: document-id }
        {
          revoked-by: tx-sender,
          revocation-block: burn-block-height,
          reason: reason
        }
      )
      
      (map-set documents
        { document-id: document-id }
        (merge doc { status: "revoked" })
      )
      (ok true)
    )
  )
)

(define-read-only (get-document (document-id (buff 32)))
  (map-get? documents { document-id: document-id })
)

(define-read-only (verify-document (document-id (buff 32)) (document-hash (buff 32)))
  (let ((doc (map-get? documents { document-id: document-id })))
    (match doc
      document-record
      (and
        (is-eq (get hash document-record) document-hash)
        (not (is-eq (get status document-record) "revoked"))
        (< burn-block-height (get expiration-block document-record))
      )
      false
    )
  )
)

(define-read-only (get-signature (document-id (buff 32)) (signer principal))
  (map-get? document-signatures { document-id: document-id, signer: signer })
)

(define-read-only (is-authenticator-authorized (authenticator principal))
  (match (map-get? authenticators { authenticator: authenticator })
    auth-record (get authorized auth-record)
    false
  )
)

(define-read-only (get-document-status (document-id (buff 32)))
  (match (map-get? documents { document-id: document-id })
    doc-record (get status doc-record)
    "not-found"
  )
)

(define-read-only (get-total-documents)
  (var-get total-documents)
)
