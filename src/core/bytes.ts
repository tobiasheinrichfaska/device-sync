/** A `Uint8Array` of any realm (iframe, vm context); typed arrays of other kinds, arrays and strings are not. Internal: not exported from the package. */
export function isUint8Array(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) && Object.prototype.toString.call(value) === '[object Uint8Array]'
  );
}

const tag = (value: unknown): string => Object.prototype.toString.call(value);

/** An `ArrayBuffer` of any realm. Internal: not exported from the package. */
export function isArrayBuffer(value: unknown): value is ArrayBuffer {
  return tag(value) === '[object ArrayBuffer]';
}

/** A `Float32Array` of any realm. Internal: not exported from the package. */
export function isFloat32Array(value: unknown): value is Float32Array {
  return ArrayBuffer.isView(value) && tag(value) === '[object Float32Array]';
}

/** A `Uint8ClampedArray` of any realm. Internal: not exported from the package. */
export function isUint8ClampedArray(value: unknown): value is Uint8ClampedArray {
  return ArrayBuffer.isView(value) && tag(value) === '[object Uint8ClampedArray]';
}
