// Curated list of npm's most popular / most-imitated packages — the
// highest-value targets for typosquatting, since attackers optimize
// for maximum accidental-install volume. Embedded at compile time so
// the service has zero external dependency during a scan.
pub const POPULAR_PACKAGES: &[&str] = &[
    "express", "react", "lodash", "axios", "chalk", "commander",
    "request", "async", "moment", "underscore", "debug", "colors",
    "webpack", "babel-core", "eslint", "typescript", "jest", "mocha",
    "react-dom", "vue", "angular", "jquery", "bluebird", "yargs",
    "glob", "minimist", "semver", "uuid", "dotenv", "cors",
    "body-parser", "mongoose", "socket.io", "redux", "next",
    "prettier", "nodemon", "pm2", "winston", "morgan", "helmet",
    "passport", "bcrypt", "jsonwebtoken", "multer", "node-fetch",
    "rxjs", "immutable", "classnames", "prop-types",
];
