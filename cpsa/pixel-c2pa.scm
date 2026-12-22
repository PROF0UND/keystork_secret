;; Shree Ram
(herald "Google's implementation of C2PA on Pixel devices")
(defprotocol pixel-c2pa basic
 
 ;; this is the google pixel phone 
  (defrole pixel
    (vars
      (pixel name)
      	(nonce metadata challange-request nonce-experation-info attestation-chain attestation-info     	certificate-sign-request X509-certificate ca-certificate-chain photo generate_manifest text)
	(attestation-public-key akey)
 	(c2pa-public-key akey))
 	
      (trace
      (send challange-request)
      (recv (cat nonce nonce-experation-info))
      (send (cat nonce nonce-experation-info))
        
;; recives the attesation chain from the strong box
	(recv (cat (enc (cat "attestation" nonce attestation-info c2pa-public-key) 
	(invk attestation-public-key)) attestation-chain))
;; step 2 send certificate signing request to storngbox to get signed and req 
	(send (cat "Sign Certificate-sign-request" c2pa-public-key certificate-sign-request))
;; Recvives the signed certificate
	(recv (enc (cat "Signed Certificate-sign-request" c2pa-public-key certificate-sign-request)	(invk c2pa-public-key)))
	;;the sends  csr  send to google 
	(send (cat "enrollAndroid"(cat "csr" c2pa-public-key certificate-sign-request 
;;  the attesation chain 
       (enc (cat "Signed Certificate-sign-request" c2pa-public-key certificate-sign-request ) (invk 	c2pa-public-key)))  attestation-chain))
;; recvices the x509 cert and ca-cert chain
  	(recv (cat X509-certificate ca-certificate-chain))
 ;; take picture and manifast is generated
 	(send (cat "Taking Picture" generate_manifest (hash photo)))    
  	(recv (enc (cat "Signed Picture" generate_manifest  (hash photo)) (invk c2pa-public-key)))
  ;; only thing remaning is to combine  all the sined photo has genearate manifesrt x509 ca cert chain 
)
)

 (defrole pixel-strongbox
    (vars
      (pixel googel-service name)
      (nonce metadata challange-request nonce-experation-info certificate attestation-info   	attestation-chain certificate-sign-request photo generate_manifest text)     
    (attestation-public-key akey)
    (c2pa-public-key akey))

    (trace
      (recv (cat nonce nonce-experation-info))
;; after nonce is reciver teh storng box gerate a attesation chian certifcate 

    ;;  (send (enc attestation-chain ( hash nonce nonce-experation-info strongbox-key )))
	 (send  (cat  (enc  (cat "attestation" nonce attestation-info c2pa-public-key) 
	(invk attestation-public-key)) attestation-chain))

;; this is the request to sign
	(recv (cat "Sign Certificate-sign-request" c2pa-public-key certificate-sign-request))
;; this is siginging it and sending it back to pixel for attastation chain
	(send (enc (cat "Signed Certificate-sign-request" c2pa-public-key certificate-sign-request)	(invk c2pa-public-key)))

    ;; requesting c2pa cert after picture is taken and being processed
   (recv (cat "Taking Picture" generate_manifest (hash photo)))
;; signed usign generated c2pa key
   (send (enc (cat "Signed Picture" generate_manifest  (hash photo)) (invk c2pa-public-key)))
 
)
    ;;secreat private key that exist in the strong box 
  (non-orig (invk attestation-public-key))
    ;; this is the freshly geneearated keypair
  (uniq-gen c2pa-public-key)

  )

  (defrole google-service
    (vars
      (google-service pixel name)
      (nonce challange-request nonce-experation-info attestation-chain  certificate-sign-request X509-certificate ca-certificate-chain text)
 	(c2pa-public-key akey)
	(attestation-public-key akey))
    (trace
      (recv challange-request)
      (send (cat nonce nonce-experation-info))
	(recv (cat "enrollAndroid"(cat "csr" c2pa-public-key certificate-sign-request  
	(enc (cat "Signed Certificate-sign-request" c2pa-public-key certificate-sign-request )
        (invk c2pa-public-key)))
    	attestation-chain))

    (send (cat X509-certificate ca-certificate-chain))

)
  (uniq-orig nonce)
  )
)
 
(defskeleton pixel-c2pa
  (vars
    (challange-request nonce nonce-experation-info
      attestation-chain certificate-sign-request
      attestation-info X509-certificate
      ca-certificate-chain photo generate_manifest  text)
    (attestation-public-key c2pa-public-key akey))

  ;; Pixel: 10 events
  (defstrandmax pixel
    (challange-request challange-request)
    (nonce nonce)
    (nonce-experation-info nonce-experation-info)
    (attestation-chain attestation-chain)
    (attestation-info attestation-info)
    (certificate-sign-request certificate-sign-request)
    (X509-certificate X509-certificate)
    (ca-certificate-chain ca-certificate-chain)
    (attestation-public-key attestation-public-key)
    (photo photo)
    (generate_manifest  generate_manifest)
    (c2pa-public-key c2pa-public-key))

  ;; Google Service: 4 events
  (defstrandmax google-service 
    (challange-request challange-request)
    (nonce nonce)
    (nonce-experation-info nonce-experation-info)
    (attestation-chain attestation-chain)
    (certificate-sign-request certificate-sign-request)
    (X509-certificate X509-certificate)
    (ca-certificate-chain ca-certificate-chain)
    (c2pa-public-key c2pa-public-key))

  ;; StrongBox: 6 events
(defstrandmax pixel-strongbox 
  (nonce nonce)
  (nonce-experation-info nonce-experation-info)
  (attestation-chain attestation-chain)
  (attestation-info attestation-info)
  (certificate-sign-request certificate-sign-request)
  (attestation-public-key attestation-public-key)
  (c2pa-public-key c2pa-public-key)
  (photo photo)
  (generate_manifest generate_manifest))

  (non-orig (invk attestation-public-key))
  (non-orig (invk c2pa-public-key))



)

(defskeleton pixel-c2pa
  (vars
    (challange-request nonce nonce-experation-info
      attestation-chain certificate-sign-request
      attestation-info X509-certificate
      ca-certificate-chain photo generate_manifest  text)
    (attestation-public-key c2pa-public-key akey))

  ;; Pixel: 10 events
  (defstrand pixel 10
    (challange-request challange-request)
    (nonce nonce)
    (nonce-experation-info nonce-experation-info)
    (attestation-chain attestation-chain)
    (attestation-info attestation-info)
    (certificate-sign-request certificate-sign-request)
    (X509-certificate X509-certificate)
    (ca-certificate-chain ca-certificate-chain)
    (attestation-public-key attestation-public-key)
    (photo photo)
    (generate_manifest  generate_manifest)
    (c2pa-public-key c2pa-public-key))

  ;; Google Service: 4 events
  (defstrand google-service 4
    (challange-request challange-request)
    (nonce nonce)
    (nonce-experation-info nonce-experation-info)
    (attestation-chain attestation-chain)
    (certificate-sign-request certificate-sign-request)
    (X509-certificate X509-certificate)
    (ca-certificate-chain ca-certificate-chain)
    (c2pa-public-key c2pa-public-key))

  ;; StrongBox: 6 events
(defstrand pixel-strongbox 6
  (nonce nonce)
  (nonce-experation-info nonce-experation-info)
  (attestation-chain attestation-chain)
  (attestation-info attestation-info)
  (certificate-sign-request certificate-sign-request)
  (attestation-public-key attestation-public-key)
  (c2pa-public-key c2pa-public-key)
  (photo photo)
  (generate_manifest generate_manifest))

  (non-orig (invk attestation-public-key))
  (non-orig (invk c2pa-public-key))

;; here we used precedes to follow steps in order
(precedes
  ;; Stage 1: Challenge and attestation
  ((0 0) (1 0))  ;; Pixel -> Google: challenge request
  ((1 1) (0 1))  ;; Google -> Pixel: nonce
  ((0 2) (2 0))  ;; Pixel -> StrongBox: nonce
  ((2 1) (0 3))  ;; StrongBox -> Pixel: attestation

  ;; Stage 2: Certificate enrollment
  ((0 4) (2 2))  ;; Pixel -> StrongBox: CSR request
  ((2 3) (0 5))  ;; StrongBox -> Pixel: signed CSR
  ((0 6) (1 2))  ;; Pixel -> Google: enrollAndroid
  ((1 3) (0 7))  ;; Google -> Pixel: X.509 certificate

  ;; Stage 3: Picture signing
  ((0 8) (2 4))  ;; Pixel -> StrongBox: sign request
  ((2 5) (0 9))) ;; StrongBox -> Pixel: signature


)

