export class InputValidator {
    /**
     * Checks each field in this order: required, type, minLength, maxLength, pattern.
     * The pattern is only tested when the value passed its type and length checks,
     * so a maxLength rule keeps an oversized value away from a slow (backtracking)
     * regex. The other fields are still checked.
     */
    validateSchema(input: any, schema: any): {
        valid: boolean;
        errors: {
            field: string;
            code: string;
            message: string;
        }[];
    };
    validateEmail(value: any): boolean;
    validateUrl(value: any): boolean;
    validateLength(value: any, { min, max }?: {
        min?: number;
        max?: number;
    }): boolean;
}
