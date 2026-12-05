export class InputValidator {
    validateSchema(input: any, schema: any, options?: {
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
        data: any;
    };
    validateEmail(value: any): boolean;
    validateUrl(value: any): boolean;
    validateLength(value: any, { min, max }?: {
        min?: number;
        max?: number;
    }): boolean;
}
