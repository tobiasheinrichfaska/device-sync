/** A `Uint8Array` of any realm (iframe, vm context); typed arrays of other kinds, arrays and strings are not. Internal: not exported from the package. */
export function isUint8Array(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === '[object Uint8Array]'
  );
}
