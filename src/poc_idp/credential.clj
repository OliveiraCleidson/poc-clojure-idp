(ns poc-idp.credential
  "Password credential material inspection and array cleanup.")

(defn wipe! [^chars value]
  (when value
    (java.util.Arrays/fill value \u0000)))

(defn code-point-count ^long [^chars value]
  (Character/codePointCount value 0 (alength value)))

(defn same-common-value? [^chars candidate ^chars common]
  (and (= (alength candidate) (alength common))
       (loop [index 0]
         (if (= index (alength candidate))
           true
           (if (= (Character/toLowerCase (int (aget candidate index)))
                  (Character/toLowerCase (int (aget common index))))
             (recur (inc index))
             false)))))
