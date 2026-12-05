export class InputValidator {
    /**
     * Validates `input` against a schema of per-field rules.
     *
     * Rules may be flat (`minLength`, `pattern`, `type`, ...) or structural:
     * `min`/`max`/`integer` for numbers, `equals` to require another field's
     * value, `type: "object"` with a nested `schema`, and `type: "array"` with
     * `items` plus an optional `maxItems`.
     *
     * `options.unknownKeys` decides what happens to fields the schema never
     * mentions — the mass-assignment hole behind Juice Shop's "Admin
     * Registration" attack: `"allow"` keeps today's behaviour, `"reject"` adds an
     * `unknown` error, `"strip"` drops them from the returned `data`.
     *
     * Stripping reaches only what the schema describes: give an object rule a
     * nested `schema` to strip its inner keys. A bare `type: "object"` rule is
     * pass-through, because without a schema the validator cannot know which
     * inner keys are allowed.
     *
     * @param {Record<string, any>} input
     * @param {Record<string, {
     *   required?: boolean,
     *   type?: "string" | "number" | "boolean" | "object" | "array",
     *   minLength?: number,
     *   maxLength?: number,
     *   pattern?: RegExp,
     *   min?: number,
     *   max?: number,
     *   integer?: boolean,
     *   equals?: string,
     *   schema?: Record<string, any>,
     *   items?: Record<string, any>,
     *   maxItems?: number,
     * }>} schema
     * @param {{unknownKeys?: "allow" | "reject" | "strip", maxDepth?: number, maxItems?: number}} [options]
     * @returns {{valid: boolean, errors: {field: string, code: string, message: string}[], data: Record<string, any>}}
     */
    validateSchema(input: Record<string, any>, schema: Record<string, {
        required?: boolean;
        type?: "string" | "number" | "boolean" | "object" | "array";
        minLength?: number;
        maxLength?: number;
        pattern?: RegExp;
        min?: number;
        max?: number;
        integer?: boolean;
        equals?: string;
        schema?: Record<string, any>;
        items?: Record<string, any>;
        maxItems?: number;
    }>, options?: {
        unknownKeys?: "allow" | "reject" | "strip";
        maxDepth?: number;
        maxItems?: number;
    }): {
        valid: boolean;
        errors: {
            field: string;
            code: string;
            message: string;
        }[];
        data: Record<string, any>;
    };
    validateEmail(value: any): boolean;
    validateUrl(value: any): boolean;
    validateLength(value: any, { min, max }?: {
        min?: number;
        max?: number;
    }): boolean;
    #private;
}
